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
        self.menuItem = JMenuItem('gofunc')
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

        # Get URL and method
        url = iRequestInfo.getUrl().toString()
        method = iRequestInfo.getMethod()

        # Generate function name from URL path
        path = iRequestInfo.getUrl().getPath()
        func_name = self.generateFunctionName(path, method)

        # Start building the Go function
        payload = "// Required imports:\n"
        payload += "// import (\n"
        payload += "//     \"io\"\n"
        payload += "//     \"net/http\"\n"
        if self.body:
            payload += "//     \"strings\"\n"
        payload += "// )\n\n"

        # Function signature
        payload += "func %s() (*http.Response, error) {\n" % func_name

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
        payload += '\t\treturn nil, err\n'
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
        payload += '\treturn client.Do(req)\n'
        payload += '}\n'

        # Copy to clipboard
        s = StringSelection(payload)
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(s, s)
        print(payload)

        # Reset state
        self.headers = {}
        self.cookies = {}
        self.body = None

    def generateFunctionName(self, path, method):
        # Clean up the path to create a valid function name
        # Remove leading/trailing slashes and split by '/'
        parts = [p for p in path.split('/') if p]

        if not parts:
            return method.lower() + "Request"

        # Convert to camelCase
        name = method.lower()
        for part in parts:
            # Remove non-alphanumeric characters and capitalize
            cleaned = re.sub(r'[^a-zA-Z0-9]', '', part)
            if cleaned:
                name += cleaned.capitalize()

        return name if name else "makeRequest"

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
        callbacks.setExtensionName('gofunc')
        callbacks.registerContextMenuFactory(self)
        self.mCallBacks = callbacks
        print('gofunc loaded')
        return

    def createMenuItems(self, ctxMenuInvocation):
        self.ctxMenuInvocation = ctxMenuInvocation
        return [self.menuItem]
