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
        self.menuItem = JMenuItem('gocurl')
        self.menuItem.addActionListener(self)
        self.headers = {}
        self.cookies = {}
        self.body = None

    def _build(self):
        # Grab first selected message
        iRequestInfo = self._helpers.analyzeRequest(self.ctxMenuInvocation.getSelectedMessages()[0])
        self.body = ''.join(map(chr, self.ctxMenuInvocation.getSelectedMessages()[0].getRequest())).split('\r\n\r\n')[1]

        if iRequestInfo is None:
            return

        # Start building the Go code
        payload = "package main\n\n"
        payload += "import (\n"
        payload += "\t\"fmt\"\n"
        payload += "\t\"io\"\n"
        payload += "\t\"net/http\"\n"
        if self.body:
            payload += "\t\"strings\"\n"
        payload += ")\n\n"

        # Add the printResponse function
        payload += "func printResponse(resp *http.Response) {\n"
        payload += "\tfmt.Println(\"HTTP/\" + resp.Proto + \" \" + resp.Status)\n"
        payload += "\tfor key, values := range resp.Header {\n"
        payload += "\t\tfor _, value := range values {\n"
        payload += "\t\t\tfmt.Printf(\"%s: %s\\n\", key, value)\n"
        payload += "\t\t}\n"
        payload += "\t}\n"
        payload += "\tfmt.Println()\n"
        payload += "\tbody, err := io.ReadAll(resp.Body)\n"
        payload += "\tif err != nil {\n"
        payload += "\t\tfmt.Println(\"Error reading response body:\", err)\n"
        payload += "\t\treturn\n"
        payload += "\t}\n"
        payload += "\tfmt.Println(string(body))\n"
        payload += "}\n\n"

        payload += "func main() {\n"

        # Get URL and method
        url = iRequestInfo.getUrl().toString()
        method = iRequestInfo.getMethod()

        # Process headers - remove blacklisted ones
        header_list = iRequestInfo.getHeaders()[1:]
        for item in header_list:
            if ': ' in item:
                k, v = item.split(': ', 1)
                if k not in self.BLACKLIST:
                    self.headers[k] = v

        # Process cookies
        cookie_params = [c for c in iRequestInfo.getParameters() if c.getType() == IParameter.PARAM_COOKIE]
        for c in cookie_params:
            self.cookies[c.getName()] = c.getValue()

        # Handle content type
        reqType = iRequestInfo.getContentType()
        if reqType in self.fMap:
            self.fMap[reqType](iRequestInfo)

        # Build the request body
        if self.body:
            escaped_body = self.body.replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n').replace('\r', '\\r').replace('\t', '\\t')
            payload += '\tpayload := strings.NewReader("%s")\n\n' % escaped_body
            payload += '\treq, err := http.NewRequest("%s", "%s", payload)\n' % (method, url)
        else:
            payload += '\treq, err := http.NewRequest("%s", "%s", nil)\n' % (method, url)

        payload += '\tif err != nil {\n'
        payload += '\t\tfmt.Println("Error creating request:", err)\n'
        payload += '\t\treturn\n'
        payload += '\t}\n\n'

        # Add headers
        if self.headers:
            for k, v in self.headers.iteritems():
                escaped_key = k.replace('\\', '\\\\').replace('"', '\\"')
                escaped_val = v.replace('\\', '\\\\').replace('"', '\\"')
                payload += '\treq.Header.Add("%s", "%s")\n' % (escaped_key, escaped_val)
            payload += '\n'

        # Add cookies
        if self.cookies:
            for k, v in self.cookies.iteritems():
                escaped_key = k.replace('\\', '\\\\').replace('"', '\\"')
                escaped_val = v.replace('\\', '\\\\').replace('"', '\\"')
                payload += '\treq.AddCookie(&http.Cookie{Name: "%s", Value: "%s"})\n' % (escaped_key, escaped_val)
            payload += '\n'

        # Execute request
        payload += '\tclient := &http.Client{}\n'
        payload += '\tresp, err := client.Do(req)\n'
        payload += '\tif err != nil {\n'
        payload += '\t\tfmt.Println("Error executing request:", err)\n'
        payload += '\t\treturn\n'
        payload += '\t}\n'
        payload += '\tdefer resp.Body.Close()\n\n'

        # Call printResponse
        payload += '\tprintResponse(resp)\n'
        payload += '}\n'

        # Copy to clipboard
        s = StringSelection(payload)
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(s, s)
        print(payload)

        # Reset state
        self.headers = {}
        self.cookies = {}
        self.body = None

    def actionPerformed(self, actionEvent):
        self._build()

    def handleXML(self, requestInfo):
        self.body = ''.join([line.strip() for line in xml.dom.minidom.parseString(self.body).toprettyxml().split('\n')])

    def handleJSON(self, requestInfo):
        try:
            self.body = json.dumps(json.loads(self.body))
        except:
            pass

    def handleNone(self, requestInfo):
        if len(self.body) == 0:
            self.body = None

    def handleURLEncoded(self, requestInfo):
        self.body = '&'.join([('%s=%s' % (p.getName(), p.getValue())) for p in requestInfo.getParameters() if p.getType() == IParameter.PARAM_BODY])

    def registerExtenderCallbacks(self, callbacks):
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName('gocurl')
        callbacks.registerContextMenuFactory(self)
        self.mCallBacks = callbacks
        print('gocurl loaded')
        return

    def createMenuItems(self, ctxMenuInvocation):
        self.ctxMenuInvocation = ctxMenuInvocation
        return [self.menuItem]
