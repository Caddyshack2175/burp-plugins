from burp import IBurpExtender, IContextMenuFactory, IContextMenuInvocation
from javax.swing import JMenuItem
from java.util import ArrayList


class BurpExtender(IBurpExtender, IContextMenuFactory):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()

        callbacks.setExtensionName("Send Multiple to Repeater")
        callbacks.registerContextMenuFactory(self)

        print("Send Multiple to Repeater extension loaded")

    def createMenuItems(self, invocation):
        menu_list = ArrayList()

        # Only show menu item when requests are selected
        context = invocation.getInvocationContext()
        if context in [IContextMenuInvocation.CONTEXT_MESSAGE_EDITOR_REQUEST,
                       IContextMenuInvocation.CONTEXT_MESSAGE_VIEWER_REQUEST,
                       IContextMenuInvocation.CONTEXT_PROXY_HISTORY,
                       IContextMenuInvocation.CONTEXT_TARGET_SITE_MAP_TABLE,
                       IContextMenuInvocation.CONTEXT_TARGET_SITE_MAP_TREE,
                       IContextMenuInvocation.CONTEXT_INTRUDER_ATTACK_RESULTS,
                       IContextMenuInvocation.CONTEXT_SEARCH_RESULTS]:

            menu_item = JMenuItem("Send to Repeater (Multiple)")
            menu_item.addActionListener(lambda event: self.send_to_repeater(invocation))
            menu_list.add(menu_item)

        return menu_list

    def send_to_repeater(self, invocation):
        messages = invocation.getSelectedMessages()

        if messages is None or len(messages) == 0:
            print("No requests selected")
            return

        count = 0
        for message in messages:
            http_service = message.getHttpService()
            request = message.getRequest()

            if request is not None:
                # Send to Repeater with a tab name based on the URL
                request_info = self._helpers.analyzeRequest(http_service, request)
                url = request_info.getUrl()

                # Create a descriptive tab name
                tab_name = url.getPath()
                if len(tab_name) > 50:
                    tab_name = tab_name[:47] + "..."
                if tab_name == "" or tab_name == "/":
                    tab_name = url.getHost()

                use_https = http_service.getProtocol() == "https"

                self._callbacks.sendToRepeater(
                    http_service.getHost(),
                    http_service.getPort(),
                    use_https,
                    request,
                    tab_name
                )
                count += 1

        print("Sent {} request(s) to Repeater".format(count))
                              
