import json
import xml.dom.minidom
from burp import IBurpExtender
from burp import IParameter
from burp import IContextMenuFactory
from burp import IExtensionHelpers
from burp import IRequestInfo
from javax.swing import JMenuItem
from java.awt.datatransfer import Clipboard, StringSelection
from java.awt import Toolkit
from java.awt.event import ActionListener
from java.awt.event import ActionEvent
import re

class BurpExtender(IBurpExtender, IContextMenuFactory, ActionListener):

    # Blacklisted headers that Go's http client handles automatically
    BLACKLIST = ['Content-Length', 'Host', 'Connection']

    def __init__(self):
        self.fMap = {
            IRequestInfo.CONTENT_TYPE_URL_ENCODED : self.handleURLEncoded,
            IRequestInfo.CONTENT_TYPE_JSON : self.handleJSON,
            IRequestInfo.CONTENT_TYPE_XML: self.handleXML,
            IRequestInfo.CONTENT_TYPE_NONE : self.handleNone,
            IRequestInfo.CONTENT_TYPE_UNKNOWN : self.handleNone
        }
        self.menuItem = JMenuItem('gosequence')
        self.menuItem.addActionListener(self)

    def generateFunctionName(self, path, method, index):
        """Generate a function name from URL path and method"""
        parts = [p for p in path.split('/') if p]

        if not parts:
            return "request%d" % (index + 1)

        # Convert to camelCase
        name = method.lower()
        for part in parts:
            # Remove non-alphanumeric characters and capitalize
            cleaned = re.sub(r'[^a-zA-Z0-9]', '', part)
            if cleaned:
                name += cleaned.capitalize()

        name += "Request%d" % (index + 1)
        return name if name else ("request%d" % (index + 1))

    def processRequest(self, message, index):
        """Process a single request and return the function code"""
        iRequestInfo = self._helpers.analyzeRequest(message)
        body = ''.join(map(chr, message.getRequest())).split('\r\n\r\n')[1]

        if iRequestInfo is None:
            return "", ""

        headers = {}
        cookies = {}
        request_body = None

        # Get URL and method
        url = iRequestInfo.getUrl().toString()
        method = iRequestInfo.getMethod()
        path = iRequestInfo.getUrl().getPath()

        # Generate function name
        func_name = self.generateFunctionName(path, method, index)

        # Process headers - remove blacklisted ones
        header_list = iRequestInfo.getHeaders()[1:]
        for item in header_list:
            if ': ' in item:
                k, v = item.split(': ', 1)
                if k not in self.BLACKLIST:
                    headers[k] = v

        # Process cookies
        cookie_params = [c for c in iRequestInfo.getParameters() if c.getType() == IParameter.PARAM_COOKIE]
        for c in cookie_params:
            cookies[c.getName()] = c.getValue()

        # Handle content type
        reqType = iRequestInfo.getContentType()
        if reqType == IRequestInfo.CONTENT_TYPE_JSON:
            try:
                request_body = json.dumps(json.loads(body))
            except:
                request_body = body
        elif reqType == IRequestInfo.CONTENT_TYPE_URL_ENCODED:
            request_body = '&'.join([('%s=%s' % (p.getName(), p.getValue())) for p in iRequestInfo.getParameters() if p.getType() == IParameter.PARAM_BODY])
        elif reqType == IRequestInfo.CONTENT_TYPE_XML:
            request_body = ''.join([line.strip() for line in xml.dom.minidom.parseString(body).toprettyxml().split('\n')])
        elif len(body) > 0:
            request_body = body

        # Build function code
        code = "// %s executes: %s %s\n" % (func_name, method, url)
        code += "func %s() (*http.Response, error) {\n" % func_name

        # Build request body
        if request_body:
            escaped_body = request_body.replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n').replace('\r', '\\r').replace('\t', '\\t')
            code += '\tpayload := strings.NewReader("%s")\n' % escaped_body
            code += '\treq, err := http.NewRequest("%s", "%s", payload)\n' % (method, url)
        else:
            code += '\treq, err := http.NewRequest("%s", "%s", nil)\n' % (method, url)

        code += '\tif err != nil {\n'
        code += '\t\treturn nil, err\n'
        code += '\t}\n\n'

        # Add headers
        if headers:
            for k, v in headers.iteritems():
                escaped_key = k.replace('\\', '\\\\').replace('"', '\\"')
                escaped_val = v.replace('\\', '\\\\').replace('"', '\\"')
                code += '\treq.Header.Add("%s", "%s")\n' % (escaped_key, escaped_val)
            code += '\n'

        # Add cookies (using Cookie header to avoid value validation issues)
        if cookies:
            cookie_pairs = []
            for k, v in cookies.iteritems():
                cookie_pairs.append('%s=%s' % (k, v))
            cookie_header = '; '.join(cookie_pairs)
            escaped_cookie = cookie_header.replace('\\', '\\\\').replace('"', '\\"')
            code += '\treq.Header.Add("Cookie", "%s")\n' % escaped_cookie
            code += '\n'

        # Execute request
        code += '\tclient := &http.Client{}\n'
        code += '\treturn client.Do(req)\n'
        code += '}\n\n'

        return code, func_name

    def _build(self):
        # Grab all selected messages
        selected_messages = self.ctxMenuInvocation.getSelectedMessages()

        if not selected_messages or len(selected_messages) == 0:
            return

        # Start building the Go code
        payload = "package main\n\n"
        payload += "import (\n"
        payload += "\t\"fmt\"\n"
        payload += "\t\"io\"\n"
        payload += "\t\"net/http\"\n"
        payload += "\t\"strings\"\n"
        payload += ")\n\n"

        # Define RequestFunc type
        payload += "// RequestFunc is a function that executes an HTTP request\n"
        payload += "type RequestFunc func() (*http.Response, error)\n\n"

        # Define RequestSequence struct
        payload += "// RequestSequence holds a sequence of HTTP requests to execute\n"
        payload += "type RequestSequence struct {\n"
        payload += "\tRequests []RequestFunc\n"
        payload += "}\n\n"

        # Define NewRequestSequence constructor
        payload += "// NewRequestSequence creates a new request sequence\n"
        payload += "func NewRequestSequence() *RequestSequence {\n"
        payload += "\treturn &RequestSequence{\n"
        payload += "\t\tRequests: make([]RequestFunc, 0),\n"
        payload += "\t}\n"
        payload += "}\n\n"

        # Define Add method
        payload += "// Add adds a request function to the sequence\n"
        payload += "func (rs *RequestSequence) Add(reqFunc RequestFunc) {\n"
        payload += "\trs.Requests = append(rs.Requests, reqFunc)\n"
        payload += "}\n\n"

        # Define Execute method
        payload += "// Execute runs all requests in sequence until the queue is empty\n"
        payload += "func (rs *RequestSequence) Execute() error {\n"
        payload += "\tfmt.Printf(\"Executing %d requests in sequence...\\n\\n\", len(rs.Requests))\n\n"
        payload += "\tfor i, reqFunc := range rs.Requests {\n"
        payload += "\t\tfmt.Printf(\"[%d/%d] Executing request...\\n\", i+1, len(rs.Requests))\n\n"
        payload += "\t\tresp, err := reqFunc()\n"
        payload += "\t\tif err != nil {\n"
        payload += "\t\t\tfmt.Printf(\"[%d/%d] Error: %v\\n\\n\", i+1, len(rs.Requests), err)\n"
        payload += "\t\t\treturn err\n"
        payload += "\t\t}\n\n"
        payload += "\t\tbody, _ := io.ReadAll(resp.Body)\n"
        payload += "\t\tresp.Body.Close()\n\n"
        payload += "\t\tfmt.Printf(\"[%d/%d] Status: %s\\n\", i+1, len(rs.Requests), resp.Status)\n"
        payload += "\t\tfmt.Printf(\"[%d/%d] Body Length: %d bytes\\n\\n\", i+1, len(rs.Requests), len(body))\n"
        payload += "\t\tfmt.Printf(\"[%d/%d] Body: %s\\n\\n\", i+1, len(rs.Requests), string(body))\n"
        payload += "\t}\n\n"
        payload += "\tfmt.Println(\"All requests completed successfully!\")\n"
        payload += "\treturn nil\n"
        payload += "}\n\n"

        # Generate all request functions
        func_names = []
        for i, message in enumerate(selected_messages):
            func_code, func_name = self.processRequest(message, i)
            payload += func_code
            func_names.append(func_name)

        # Generate main function
        payload += "func main() {\n"
        payload += "\t// Create a new request sequence\n"
        payload += "\tseq := NewRequestSequence()\n\n"
        payload += "\t// Add all requests to the sequence\n"
        for func_name in func_names:
            payload += "\tseq.Add(%s)\n" % func_name
        payload += "\n\t// Execute all requests in order\n"
        payload += "\tif err := seq.Execute(); err != nil {\n"
        payload += "\t\tfmt.Println(\"Sequence execution failed:\", err)\n"
        payload += "\t}\n"
        payload += "}\n"

        # Copy to clipboard
        s = StringSelection(payload)
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(s, s)
        print(payload)

    def actionPerformed(self, actionEvent):
        self._build()

    def handleXML(self, requestInfo):
        pass

    def handleJSON(self, requestInfo):
        pass

    def handleNone(self, requestInfo):
        pass

    def handleURLEncoded(self, requestInfo):
        pass

    def registerExtenderCallbacks(self, callbacks):
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName('gosequence')
        callbacks.registerContextMenuFactory(self)
        self.mCallBacks = callbacks
        print('gosequence loaded')
        return

    def createMenuItems(self, ctxMenuInvocation):
        self.ctxMenuInvocation = ctxMenuInvocation
        return [self.menuItem]
