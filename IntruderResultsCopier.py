from burp import IBurpExtender, IContextMenuFactory, IContextMenuInvocation
from javax.swing import JMenuItem, JMenu
from java.awt import Toolkit
from java.awt.datatransfer import StringSelection
from java.util import ArrayList


class BurpExtender(IBurpExtender, IContextMenuFactory):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()

        callbacks.setExtensionName("Intruder Results Copier")
        callbacks.registerContextMenuFactory(self)

        print("Intruder Results Copier extension loaded")

    def createMenuItems(self, invocation):
        menu_list = ArrayList()

        # Only show menu in Intruder attack results context
        context = invocation.getInvocationContext()
        if context == IContextMenuInvocation.CONTEXT_INTRUDER_ATTACK_RESULTS:

            # Create submenu for different copy options
            main_menu = JMenu("Copy to Clipboard")

            # Option 1: Copy Payloads (most common)
            copy_payloads = JMenuItem("Copy Payloads")
            copy_payloads.addActionListener(lambda event: self.copy_column_data(invocation, "payload"))
            main_menu.add(copy_payloads)

            # Option 2: Copy Status Codes
            copy_status = JMenuItem("Copy Status Codes")
            copy_status.addActionListener(lambda event: self.copy_column_data(invocation, "status"))
            main_menu.add(copy_status)

            # Option 3: Copy Response Lengths
            copy_lengths = JMenuItem("Copy Response Lengths")
            copy_lengths.addActionListener(lambda event: self.copy_column_data(invocation, "length"))
            main_menu.add(copy_lengths)

            # Option 4: Copy Full URLs
            copy_urls = JMenuItem("Copy URLs")
            copy_urls.addActionListener(lambda event: self.copy_column_data(invocation, "url"))
            main_menu.add(copy_urls)

            main_menu.addSeparator()

            # Option 5: Copy as Tab-Separated (Payload + Status + Length)
            copy_tsv = JMenuItem("Copy as TSV (Payload, Status, Length)")
            copy_tsv.addActionListener(lambda event: self.copy_column_data(invocation, "tsv"))
            main_menu.add(copy_tsv)

            # Option 6: Copy as CSV
            copy_csv = JMenuItem("Copy as CSV (Payload, Status, Length)")
            copy_csv.addActionListener(lambda event: self.copy_column_data(invocation, "csv"))
            main_menu.add(copy_csv)

            menu_list.add(main_menu)

        return menu_list

    def copy_column_data(self, invocation, column_type):
        """
        Extract data from selected Intruder results and copy to clipboard
        """
        messages = invocation.getSelectedMessages()

        if messages is None or len(messages) == 0:
            print("[INFO] No requests selected")
            return

        data_list = []

        for message in messages:
            try:
                request_info = self._helpers.analyzeRequest(message.getHttpService(), message.getRequest())
                response = message.getResponse()

                # Extract payload from request
                # The payload is typically in the request parameters or body
                url = request_info.getUrl()

                if column_type == "payload":
                    # Try to extract payload from the request
                    # This is a simplified approach - actual payload might vary
                    payload = self.extract_payload_from_request(message)
                    if payload:
                        data_list.append(payload)

                elif column_type == "status":
                    if response:
                        response_info = self._helpers.analyzeResponse(response)
                        status_code = response_info.getStatusCode()
                        data_list.append(str(status_code))

                elif column_type == "length":
                    if response:
                        data_list.append(str(len(response)))

                elif column_type == "url":
                    data_list.append(str(url))

                elif column_type == "tsv":
                    # Tab-separated: Payload, Status, Length
                    payload = self.extract_payload_from_request(message)
                    status = ""
                    length = ""

                    if response:
                        response_info = self._helpers.analyzeResponse(response)
                        status = str(response_info.getStatusCode())
                        length = str(len(response))

                    data_list.append("{}\t{}\t{}".format(payload or "", status, length))

                elif column_type == "csv":
                    # CSV: Payload, Status, Length
                    payload = self.extract_payload_from_request(message)
                    status = ""
                    length = ""

                    if response:
                        response_info = self._helpers.analyzeResponse(response)
                        status = str(response_info.getStatusCode())
                        length = str(len(response))

                    # Escape quotes in payload
                    if payload and '"' in payload:
                        payload = payload.replace('"', '""')

                    data_list.append('"{}", {}, {}'.format(payload or "", status, length))

            except Exception as e:
                print("[ERROR] Failed to process request: {}".format(e))
                continue

        if data_list:
            # Join with newlines
            clipboard_text = "\n".join(data_list)

            # Copy to clipboard
            self.copy_to_clipboard(clipboard_text)

            print("[SUCCESS] Copied {} item(s) to clipboard".format(len(data_list)))
            print("Preview (first 3 lines):")
            for line in data_list[:3]:
                print("  {}".format(line))
            if len(data_list) > 3:
                print("  ... ({} more)".format(len(data_list) - 3))
        else:
            print("[WARNING] No data to copy")

    def extract_payload_from_request(self, message):
        """
        Extract the Intruder payload from the request.
        This attempts to find the modified parameter/value.
        """
        try:
            request = message.getRequest()
            request_info = self._helpers.analyzeRequest(message.getHttpService(), request)

            # Try to get payload from parameters
            parameters = request_info.getParameters()

            # Common Intruder payload locations:
            # 1. URL parameters
            # 2. Body parameters
            # 3. Headers

            # For simplicity, we'll try to extract the last parameter value
            # or look for common payload indicators

            if parameters:
                # Get the last parameter (often the payload in simple attacks)
                for param in parameters:
                    param_value = param.getValue()
                    if param_value:
                        # Store last non-empty value as potential payload
                        payload = param_value

                if payload:
                    return payload

            # Fallback: Try to extract from URL path
            url = request_info.getUrl()
            path = url.getPath()

            # Get the last path segment or query parameter
            if '?' in path:
                query = path.split('?')[-1]
                if '=' in query:
                    return query.split('=')[-1]
                return query

            # Last resort: return the path
            path_segments = path.split('/')
            if path_segments:
                return path_segments[-1]

            return str(url)

        except Exception as e:
            print("[ERROR] Failed to extract payload: {}".format(e))
            return None

    def copy_to_clipboard(self, text):
        """
        Copy text to system clipboard
        """
        try:
            toolkit = Toolkit.getDefaultToolkit()
            clipboard = toolkit.getSystemClipboard()
            string_selection = StringSelection(text)
            clipboard.setContents(string_selection, None)
        except Exception as e:
            print("[ERROR] Failed to copy to clipboard: {}".format(e))
                                                                         
