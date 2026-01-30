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
        self.menuItem = JMenuItem('sequenceit')
        self.menuItem.addActionListener(self)

    def processRequest(self, message, index):
        """Process a single request and return the code as a string"""
        iRequestInfo = self._helpers.analyzeRequest(message)
        body = ''.join(map(chr, message.getRequest())).split('\r\n\r\n')[1]

        if iRequestInfo is None:
            return ""

        code = ""
        headers = {}
        cookies = {}
        data = None
        json_data = None

        # Get URL and method
        url = iRequestInfo.getUrl().toString()
        method = iRequestInfo.getMethod()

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
                json_data = json.dumps(json.loads(body))
            except:
                data = body
        elif reqType == IRequestInfo.CONTENT_TYPE_URL_ENCODED:
            data = '&'.join([('%s=%s' % (p.getName(), p.getValue())) for p in iRequestInfo.getParameters() if p.getType() == IParameter.PARAM_BODY])
            if 'Content-Type' not in headers:
                headers['Content-Type'] = 'application/x-www-form-urlencoded'
        elif reqType == IRequestInfo.CONTENT_TYPE_XML:
            data = ''.join([line.strip() for line in xml.dom.minidom.parseString(body).toprettyxml().split('\n')])
            if 'Content-Type' not in headers:
                headers['Content-Type'] = 'application/xml'
        elif len(body) > 0:
            data = body

        # Build comment
        code += "\n# Request %d: %s %s\n" % (index + 1, method, url)

        # Build headers dict
        if headers:
            code += "headers_%d = {\n" % (index + 1)
            for k, v in headers.iteritems():
                code += "    '%s': '%s',\n" % (k.replace("'", "\\'"), v.replace("'", "\\'"))
            code += "}\n\n"

        # Build cookies dict
        if cookies:
            code += "cookies_%d = {\n" % (index + 1)
            for k, v in cookies.iteritems():
                code += "    '%s': '%s',\n" % (k.replace("'", "\\'"), v.replace("'", "\\'"))
            code += "}\n\n"

        # Build request call
        code += "response_%d = requests.%s(\n" % (index + 1, method.lower())
        code += "    '%s'" % url.replace("'", "\\'")

        if headers:
            code += ",\n    headers=headers_%d" % (index + 1)

        if cookies:
            code += ",\n    cookies=cookies_%d" % (index + 1)

        if json_data is not None:
            code += ",\n    json=%s" % json_data
        elif data is not None:
            code += ",\n    data='%s'" % data.replace("'", "\\'")

        code += "\n)\n"
        code += "print(f'Request %d: {response_%d.status_code}')\n" % (index + 1, index + 1)

        return code

    def _build(self):
        # Grab all selected messages
        selected_messages = self.ctxMenuInvocation.getSelectedMessages()

        if not selected_messages or len(selected_messages) == 0:
            return

        # Start building the Python script
        payload = "import requests\n"
        payload += "import json\n\n"
        payload += "# Sequential execution of %d requests\n" % len(selected_messages)

        # Process each request in order
        for i, message in enumerate(selected_messages):
            payload += self.processRequest(message, i)

        payload += "\n# All requests completed\n"
        payload += "print('\\nAll %d requests completed successfully')\n" % len(selected_messages)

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
        callbacks.setExtensionName('sequenceit')
        callbacks.registerContextMenuFactory(self)
        self.mCallBacks = callbacks
        print('sequenceit loaded')
        return

    def createMenuItems(self, ctxMenuInvocation):
        self.ctxMenuInvocation = ctxMenuInvocation
        return [self.menuItem]
