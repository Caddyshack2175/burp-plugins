from burp import IBurpExtender, IContextMenuFactory, IContextMenuInvocation
from javax.swing import JMenuItem, JOptionPane, JPanel, JLabel, JTextField, JTextArea, JScrollPane
from java.awt import GridBagLayout, GridBagConstraints, Insets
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

            menu_item_with_headers = JMenuItem("Send to Repeater (Multiple + Custom Headers)")
            menu_item_with_headers.addActionListener(lambda event: self.send_to_repeater(invocation, custom_headers=True))
            menu_list.add(menu_item_with_headers)

        return menu_list

    def show_header_dialog(self):
        panel = JPanel(GridBagLayout())
        gbc = GridBagConstraints()
        gbc.insets = Insets(5, 5, 5, 5)
        gbc.fill = GridBagConstraints.HORIZONTAL

        # Add Headers
        gbc.gridx = 0
        gbc.gridy = 0
        gbc.gridwidth = 2
        panel.add(JLabel("Add/Modify Headers (one per line, format: Header-Name: value)"), gbc)

        gbc.gridy = 1
        add_headers_area = JTextArea(5, 40)
        add_headers_area.setLineWrap(True)
        scroll_add = JScrollPane(add_headers_area)
        panel.add(scroll_add, gbc)

        # Remove Headers
        gbc.gridy = 2
        panel.add(JLabel("Remove Headers (one per line, header name only)"), gbc)

        gbc.gridy = 3
        remove_headers_area = JTextArea(3, 40)
        remove_headers_area.setLineWrap(True)
        scroll_remove = JScrollPane(remove_headers_area)
        panel.add(scroll_remove, gbc)

        result = JOptionPane.showConfirmDialog(
            None, panel, "Customize Headers",
            JOptionPane.OK_CANCEL_OPTION,
            JOptionPane.PLAIN_MESSAGE
        )

        if result == JOptionPane.OK_OPTION:
            add_headers = {}
            remove_headers = []

            # Parse headers to add/modify
            add_text = add_headers_area.getText().strip()
            if add_text:
                for line in add_text.split('\n'):
                    line = line.strip()
                    if ':' in line:
                        header_name, header_value = line.split(':', 1)
                        add_headers[header_name.strip()] = header_value.strip()

            # Parse headers to remove
            remove_text = remove_headers_area.getText().strip()
            if remove_text:
                for line in remove_text.split('\n'):
                    line = line.strip()
                    if line:
                        remove_headers.append(line)

            return add_headers, remove_headers

        return None, None

    def modify_request_headers(self, request, http_service, add_headers, remove_headers):
        request_info = self._helpers.analyzeRequest(http_service, request)
        headers = list(request_info.getHeaders())
        body_offset = request_info.getBodyOffset()
        body = request[body_offset:]

        # Remove headers (case-insensitive)
        if remove_headers:
            headers_to_keep = []
            for header in headers:
                keep = True
                for remove in remove_headers:
                    if header.lower().startswith(remove.lower() + ':') or header.lower() == remove.lower():
                        keep = False
                        break
                if keep:
                    headers_to_keep.append(header)
            headers = headers_to_keep

        # Add or modify headers
        if add_headers:
            for add_name, add_value in add_headers.items():
                # Check if header exists (case-insensitive)
                found = False
                for i, header in enumerate(headers):
                    if ':' in header:
                        existing_name = header.split(':', 1)[0].strip()
                        if existing_name.lower() == add_name.lower():
                            headers[i] = "{}: {}".format(add_name, add_value)
                            found = True
                            break

                # If not found, add new header
                if not found:
                    headers.append("{}: {}".format(add_name, add_value))

        # Build new request
        return self._helpers.buildHttpMessage(headers, body)

    def send_to_repeater(self, invocation, custom_headers=False):
        messages = invocation.getSelectedMessages()

        if messages is None or len(messages) == 0:
            print("No requests selected")
            return

        add_headers = {}
        remove_headers = []

        # Show header customization dialog if requested
        if custom_headers:
            add_headers, remove_headers = self.show_header_dialog()
            if add_headers is None and remove_headers is None:
                print("Header customization cancelled")
                return

        count = 0
        for message in messages:
            http_service = message.getHttpService()
            request = message.getRequest()

            if request is not None:
                # Modify headers if customization was requested
                if custom_headers and (add_headers or remove_headers):
                    request = self.modify_request_headers(request, http_service, add_headers, remove_headers)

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
                                                                    
