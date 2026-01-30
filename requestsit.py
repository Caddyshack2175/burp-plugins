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

    # Blacklisted headers that requests library handles automatically
    BLACKLIST = ['Content-Length', 'Host', 'Connection', 'Accept-Encoding']

    def __init__(self):
        self.fMap = {
            IRequestInfo.CONTENT_TYPE_URL_ENCODED : self.handleURLEncoded,
            IRequestInfo.CONTENT_TYPE_JSON : self.handleJSON,
            IRequestInfo.CONTENT_TYPE_XML: self.handleXML,
            IRequestInfo.CONTENT_TYPE_NONE : self.handleNone,
            IRequestInfo.CONTENT_TYPE_UNKNOWN : self.handleNone
        }
        self.menuItem = JMenuItem('requestsit')
        self.menuItem.addActionListener(self)
        self.headers = {}
        self.cookies = {}
        self.data = None
        self.json_data = None

    def _build(self):
        # Grab first selected message
        iRequestInfo = self._helpers.analyzeRequest(self.ctxMenuInvocation.getSelectedMessages()[0])
        self.body = ''.join(map(chr, self.ctxMenuInvocation.getSelectedMessages()[0].getRequest())).split('\r\n\r\n')[1]

        if iRequestInfo is None:
            return

        # Start building the Python script
        payload = "import requests\n\n"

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

        # Build the headers dict string
        if self.headers:
            payload += "headers = {\n"
            for k, v in self.headers.iteritems():
                payload += "    '%s': '%s',\n" % (k.replace("'", "\\'"), v.replace("'", "\\'"))
            payload += "}\n\n"

        # Build the cookies dict string
        if self.cookies:
            payload += "cookies = {\n"
            for k, v in self.cookies.iteritems():
                payload += "    '%s': '%s',\n" % (k.replace("'", "\\'"), v.replace("'", "\\'"))
            payload += "}\n\n"

        # Build the request call
        payload += "response = requests.%s(\n" % method.lower()
        payload += "    '%s'" % url.replace("'", "\\'")

        if self.headers:
            payload += ",\n    headers=headers"

        if self.cookies:
            payload += ",\n    cookies=cookies"

        if self.json_data is not None:
            payload += ",\n    json=%s" % self.json_data
        elif self.data is not None:
            payload += ",\n    data='%s'" % self.data.replace("'", "\\'")

        payload += "\n)\n\n"
        payload += "print(response.status_code)\n"
        payload += "print(response.text)\n"

        # Copy to clipboard
        s = StringSelection(payload)
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(s, s)
        print(payload)

        # Reset state
        self.headers = {}
        self.cookies = {}
        self.data = None
        self.json_data = None

    def actionPerformed(self, actionEvent):
        self._build()

    def handleXML(self, requestInfo):
        self.data = ''.join([line.strip() for line in xml.dom.minidom.parseString(self.body).toprettyxml().split('\n')])
        if 'Content-Type' not in self.headers:
            self.headers['Content-Type'] = 'application/xml'

    def handleJSON(self, requestInfo):
        # Store as json parameter for requests
        self.json_data = self.body
        # Ensure it's valid JSON by parsing and re-dumping
        try:
            self.json_data = json.dumps(json.loads(self.body))
        except:
            self.data = self.body

    def handleNone(self, requestInfo):
        if len(self.body) > 0:
            self.data = self.body

    def handleURLEncoded(self, requestInfo):
        self.data = '&'.join([('%s=%s' % (p.getName(), p.getValue())) for p in requestInfo.getParameters() if p.getType() == IParameter.PARAM_BODY])
        if 'Content-Type' not in self.headers:
            self.headers['Content-Type'] = 'application/x-www-form-urlencoded'

    def registerExtenderCallbacks(self, callbacks):
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName('requestsit')
        callbacks.registerContextMenuFactory(self)
        self.mCallBacks = callbacks
        print('requestsit loaded')
        return

    def createMenuItems(self, ctxMenuInvocation):
        self.ctxMenuInvocation = ctxMenuInvocation
        return [self.menuItem]
