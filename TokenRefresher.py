# Burp Suite Token Refresher Extension
# Automatically refresh authentication tokens in Repeater

from burp import IBurpExtender, IContextMenuFactory, ITab
from javax.swing import (JPanel, JLabel, JTextField, JTextArea, JButton,
                         JScrollPane, JMenuItem, JSplitPane, JComboBox,
                         BoxLayout, Box, BorderFactory, JOptionPane)
from java.awt import BorderLayout, Dimension, Color
from java.awt.event import ActionListener
from java.net import URL, HttpURLConnection
from java.io import BufferedReader, InputStreamReader, DataOutputStream
import json
import re

class BurpExtender(IBurpExtender, IContextMenuFactory, ITab, ActionListener):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()

        # Set extension name
        callbacks.setExtensionName("Token Refresher")

        # Initialize storage
        self.auth_request = ""
        self.extraction_method = "json"  # "json" or "regex"
        self.extraction_pattern = "token"
        self.token_location = "header"  # "header" or "body"
        self.header_name = "Authorization"
        self.header_prefix = "Bearer "
        self.last_token = ""

        # Create UI
        self.createUI()

        # Register context menu
        callbacks.registerContextMenuFactory(self)

        # Add tab to Burp UI
        callbacks.addSuiteTab(self)

        self._callbacks.printOutput("Token Refresher extension loaded successfully!")
        self._callbacks.printOutput("Right-click in Repeater to refresh tokens")

    def createUI(self):
        # Main panel
        self.panel = JPanel()
        self.panel.setLayout(BoxLayout(self.panel, BoxLayout.Y_AXIS))
        self.panel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10))

        # Title
        title = JLabel("Token Refresher Configuration")
        title.setFont(title.getFont().deriveFont(16.0))
        self.panel.add(title)
        self.panel.add(Box.createRigidArea(Dimension(0, 10)))

        # Auth Request Section
        auth_label = JLabel("Authentication Request (Raw HTTP):")
        self.panel.add(auth_label)
        self.panel.add(Box.createRigidArea(Dimension(0, 5)))

        self.auth_request_area = JTextArea(10, 80)
        self.auth_request_area.setLineWrap(False)
        auth_scroll = JScrollPane(self.auth_request_area)
        auth_scroll.setMaximumSize(Dimension(32767, 200))
        self.panel.add(auth_scroll)
        self.panel.add(Box.createRigidArea(Dimension(0, 10)))

        # Extraction Method
        method_panel = JPanel()
        method_panel.setLayout(BoxLayout(method_panel, BoxLayout.X_AXIS))
        method_panel.setAlignmentX(JPanel.LEFT_ALIGNMENT)
        method_panel.add(JLabel("Extraction Method: "))
        self.extraction_combo = JComboBox(["json", "regex"])
        self.extraction_combo.setMaximumSize(Dimension(150, 25))
        method_panel.add(self.extraction_combo)
        method_panel.add(Box.createHorizontalGlue())
        self.panel.add(method_panel)
        self.panel.add(Box.createRigidArea(Dimension(0, 10)))

        # Extraction Pattern
        pattern_panel = JPanel()
        pattern_panel.setLayout(BoxLayout(pattern_panel, BoxLayout.X_AXIS))
        pattern_panel.setAlignmentX(JPanel.LEFT_ALIGNMENT)
        pattern_panel.add(JLabel("Extraction Pattern: "))
        self.pattern_field = JTextField("token", 40)
        self.pattern_field.setMaximumSize(Dimension(400, 25))
        pattern_panel.add(self.pattern_field)
        pattern_panel.add(Box.createHorizontalGlue())
        self.panel.add(pattern_panel)
        self.panel.add(Box.createRigidArea(Dimension(0, 5)))

        help_label = JLabel("  JSON: Use dot notation (e.g., 'data.token' or 'access_token')")
        help_label.setFont(help_label.getFont().deriveFont(10.0))
        self.panel.add(help_label)
        help_label2 = JLabel("  Regex: Use regex pattern (e.g., '\"token\":\"([^\"]+)\"')")
        help_label2.setFont(help_label2.getFont().deriveFont(10.0))
        self.panel.add(help_label2)
        self.panel.add(Box.createRigidArea(Dimension(0, 10)))

        # Token Location
        location_panel = JPanel()
        location_panel.setLayout(BoxLayout(location_panel, BoxLayout.X_AXIS))
        location_panel.setAlignmentX(JPanel.LEFT_ALIGNMENT)
        location_panel.add(JLabel("Token Location: "))
        self.location_combo = JComboBox(["header", "body"])
        self.location_combo.setMaximumSize(Dimension(150, 25))
        location_panel.add(self.location_combo)
        location_panel.add(Box.createHorizontalGlue())
        self.panel.add(location_panel)
        self.panel.add(Box.createRigidArea(Dimension(0, 10)))

        # Header Name
        header_panel = JPanel()
        header_panel.setLayout(BoxLayout(header_panel, BoxLayout.X_AXIS))
        header_panel.setAlignmentX(JPanel.LEFT_ALIGNMENT)
        header_panel.add(JLabel("Header Name: "))
        self.header_field = JTextField("Authorization", 30)
        self.header_field.setMaximumSize(Dimension(300, 25))
        header_panel.add(self.header_field)
        header_panel.add(Box.createHorizontalGlue())
        self.panel.add(header_panel)
        self.panel.add(Box.createRigidArea(Dimension(0, 10)))

        # Header Prefix
        prefix_panel = JPanel()
        prefix_panel.setLayout(BoxLayout(prefix_panel, BoxLayout.X_AXIS))
        prefix_panel.setAlignmentX(JPanel.LEFT_ALIGNMENT)
        prefix_panel.add(JLabel("Header Prefix: "))
        self.prefix_field = JTextField("Bearer ", 30)
        self.prefix_field.setMaximumSize(Dimension(300, 25))
        prefix_panel.add(self.prefix_field)
        prefix_panel.add(Box.createHorizontalGlue())
        self.panel.add(prefix_panel)
        self.panel.add(Box.createRigidArea(Dimension(0, 10)))

        # Test button
        test_button = JButton("Test Token Extraction")
        test_button.addActionListener(self)
        test_button.setActionCommand("test")
        test_button.setMaximumSize(Dimension(200, 30))
        test_button.setAlignmentX(JPanel.LEFT_ALIGNMENT)
        self.panel.add(test_button)
        self.panel.add(Box.createRigidArea(Dimension(0, 10)))

        # Last token display
        self.token_display = JTextArea(3, 80)
        self.token_display.setLineWrap(True)
        self.token_display.setEditable(False)
        self.token_display.setBackground(Color(240, 240, 240))
        token_scroll = JScrollPane(self.token_display)
        token_scroll.setMaximumSize(Dimension(32767, 80))
        self.panel.add(JLabel("Last Extracted Token:"))
        self.panel.add(token_scroll)
        self.panel.add(Box.createRigidArea(Dimension(0, 10)))

        # Response display area
        response_label = JLabel("Last Server Response (for debugging):")
        response_label.setFont(response_label.getFont().deriveFont(12.0))
        self.panel.add(response_label)
        self.panel.add(Box.createRigidArea(Dimension(0, 5)))

        self.response_display = JTextArea(15, 80)
        self.response_display.setLineWrap(False)
        self.response_display.setEditable(False)
        self.response_display.setBackground(Color(250, 250, 250))
        self.response_display.setFont(self.response_display.getFont().deriveFont(10.0))
        response_scroll = JScrollPane(self.response_display)
        response_scroll.setMaximumSize(Dimension(32767, 300))
        self.panel.add(response_scroll)

        # Add vertical glue to push everything to top
        self.panel.add(Box.createVerticalGlue())

    def getTabCaption(self):
        return "Token Refresher"

    def getUiComponent(self):
        return self.panel

    def createMenuItems(self, invocation):
        # Only show menu in Repeater
        if invocation.getToolFlag() != self._callbacks.TOOL_REPEATER:
            return None

        menu_list = []
        menu_item = JMenuItem("Token Refresher")
        menu_item.addActionListener(MenuActionListener(self, invocation))
        menu_list.append(menu_item)

        return menu_list

    def actionPerformed(self, event):
        if event.getActionCommand() == "test":
            self.testTokenExtraction()

    def testTokenExtraction(self):
        # Save current config
        self.saveConfig()

        # Check if auth request is configured
        if not self.auth_request:
            JOptionPane.showMessageDialog(self.panel,
                "Please configure the authentication request first.",
                "Configuration Required",
                JOptionPane.WARNING_MESSAGE)
            return

        # Execute auth request
        token = self.refreshToken()

        if token:
            self.token_display.setText("Token extracted successfully:\n" + token)
            JOptionPane.showMessageDialog(self.panel,
                "Token extracted successfully!\nCheck the 'Last Extracted Token' field.",
                "Success",
                JOptionPane.INFORMATION_MESSAGE)
        else:
            self.token_display.setText("Failed to extract token. Check your configuration.")
            JOptionPane.showMessageDialog(self.panel,
                "Failed to extract token.\nCheck:\n" +
                "1. Authentication request is valid\n" +
                "2. Extraction pattern matches response format\n" +
                "3. Burp can reach the target server",
                "Extraction Failed",
                JOptionPane.ERROR_MESSAGE)

    def saveConfig(self):
        """Save configuration from UI"""
        self.auth_request = self.auth_request_area.getText()
        self.extraction_method = str(self.extraction_combo.getSelectedItem())
        self.extraction_pattern = self.pattern_field.getText()
        self.token_location = str(self.location_combo.getSelectedItem())
        self.header_name = self.header_field.getText()
        self.header_prefix = self.prefix_field.getText()

    def refreshToken(self):
        """Execute auth request and extract token using Java HTTP libraries"""
        try:
            self._callbacks.printOutput("=" * 50)
            self._callbacks.printOutput("Starting token refresh...")

            # Parse the raw HTTP request
            normalized_request = self.auth_request.replace("\r\n", "\n").replace("\r", "\n")
            lines = normalized_request.split("\n")

            if len(lines) == 0:
                self._callbacks.printError("ERROR: Empty request")
                self.response_display.setText("ERROR: Empty authentication request")
                return None

            # Parse first line (method, path, protocol)
            first_line = lines[0].strip()
            parts = first_line.split(" ")
            if len(parts) < 2:
                self._callbacks.printError("ERROR: Invalid request line: " + first_line)
                self.response_display.setText("ERROR: Invalid request line")
                return None

            method = parts[0]
            path = parts[1]

            self._callbacks.printOutput("Method: " + method)
            self._callbacks.printOutput("Path: " + path)

            # Parse headers and get host
            host = None
            port = None
            use_https = True
            headers_dict = {}
            body_start = 0

            for i in range(1, len(lines)):
                line = lines[i].strip()
                if line == "":
                    body_start = i + 1
                    break

                if ":" in line:
                    key, value = line.split(":", 1)
                    headers_dict[key.strip()] = value.strip()

                    if key.strip().lower() == "host":
                        host_value = value.strip()
                        if ":" in host_value:
                            host, port_str = host_value.split(":")
                            port = int(port_str)
                        else:
                            host = host_value

            if not host:
                self._callbacks.printError("ERROR: No Host header found")
                self.response_display.setText("ERROR: No Host header found in request")
                return None

            # Set default port
            if port is None:
                port = 443 if use_https else 80

            # Get request body
            body = "\n".join(lines[body_start:]) if body_start < len(lines) else ""

            self._callbacks.printOutput("Host: " + host)
            self._callbacks.printOutput("Port: " + str(port))
            self._callbacks.printOutput("Body: " + body)

            # Build URL
            protocol = "https" if use_https else "http"
            url_string = protocol + "://" + host + ":" + str(port) + path
            self._callbacks.printOutput("URL: " + url_string)

            # Create connection
            url = URL(url_string)
            connection = url.openConnection()
            connection.setRequestMethod(method)
            connection.setDoOutput(True)
            connection.setConnectTimeout(10000)  # 10 second timeout
            connection.setReadTimeout(10000)

            # Set headers
            for key, value in headers_dict.items():
                if key.lower() != "host":  # Host is set automatically
                    connection.setRequestProperty(key, value)
                    self._callbacks.printOutput("Header: " + key + ": " + value)

            # Send body if present
            if body:
                self._callbacks.printOutput("Sending body: " + body)
                output_stream = DataOutputStream(connection.getOutputStream())
                output_stream.writeBytes(body)
                output_stream.flush()
                output_stream.close()

            # Get response
            self._callbacks.printOutput("Sending request...")
            response_code = connection.getResponseCode()
            self._callbacks.printOutput("Response code: " + str(response_code))

            # Read response
            input_stream = connection.getInputStream() if response_code < 400 else connection.getErrorStream()
            reader = BufferedReader(InputStreamReader(input_stream))
            response_body = ""
            line = reader.readLine()
            while line is not None:
                response_body += line + "\n"
                line = reader.readLine()
            reader.close()

            self._callbacks.printOutput("Response body length: " + str(len(response_body)))
            self._callbacks.printOutput("Response body: " + response_body[:500])

            # Display in UI
            self.response_display.setText("HTTP Response (Status: " + str(response_code) + ")\n" + "=" * 80 + "\n" + response_body)

            # Extract token
            self._callbacks.printOutput("Attempting token extraction...")
            token = self.extractToken(response_body)

            if token:
                self.last_token = token
                token_preview = token[:50] + "..." if len(token) > 50 else token
                self._callbacks.printOutput("SUCCESS: Token extracted: " + token_preview)
                self._callbacks.printOutput("=" * 50)
                return token
            else:
                self._callbacks.printError("ERROR: Failed to extract token from response")
                self._callbacks.printOutput("=" * 50)
                return None

        except Exception as e:
            self._callbacks.printError("ERROR: Exception while refreshing token: " + str(e))
            import traceback
            error_trace = traceback.format_exc()
            self._callbacks.printError(error_trace)
            self._callbacks.printOutput("=" * 50)

            # Display error in UI
            error_msg = "ERROR: Exception while sending request\n\n"
            error_msg += "Error: " + str(e) + "\n\n"
            error_msg += "Full traceback:\n" + error_trace
            self.response_display.setText(error_msg)

            return None

    def extractToken(self, response_body):
        """Extract token from response body using configured method"""
        try:
            if self.extraction_method == "json":
                return self.extractTokenJSON(response_body)
            else:
                return self.extractTokenRegex(response_body)
        except Exception as e:
            self._callbacks.printError("Token extraction error: " + str(e))
            return None

    def extractTokenJSON(self, response_body):
        """Extract token using JSON path"""
        try:
            self._callbacks.printOutput("Parsing JSON response...")
            data = json.loads(response_body)

            self._callbacks.printOutput("JSON parsed successfully")
            self._callbacks.printOutput("Looking for pattern: " + self.extraction_pattern)

            # Support dot notation (e.g., "data.token")
            keys = self.extraction_pattern.split(".")
            value = data

            for i, key in enumerate(keys):
                self._callbacks.printOutput("  Accessing key [" + str(i) + "]: " + key)
                if isinstance(value, dict):
                    if key in value:
                        value = value.get(key)
                        self._callbacks.printOutput("    Found: " + str(type(value)))
                    else:
                        self._callbacks.printError("    Key '" + key + "' not found in response")
                        self._callbacks.printOutput("    Available keys: " + str(value.keys()))
                        return None
                else:
                    self._callbacks.printError("    Value is not a dict, cannot access key '" + key + "'")
                    return None

            result = str(value) if value else None
            self._callbacks.printOutput("Final extracted value type: " + str(type(value)))
            return result

        except json.JSONDecodeError as e:
            self._callbacks.printError("JSON parsing error: " + str(e))
            self._callbacks.printOutput("Response is not valid JSON")
            return None
        except Exception as e:
            self._callbacks.printError("JSON extraction error: " + str(e))
            import traceback
            self._callbacks.printError(traceback.format_exc())
            return None

    def extractTokenRegex(self, response_body):
        """Extract token using regex pattern"""
        try:
            self._callbacks.printOutput("Using regex pattern: " + self.extraction_pattern)
            match = re.search(self.extraction_pattern, response_body)
            if match:
                # Return first capture group if exists, otherwise full match
                result = match.group(1) if match.groups() else match.group(0)
                self._callbacks.printOutput("Regex match found!")
                return result
            else:
                self._callbacks.printError("Regex pattern did not match anything in response")
                return None
        except Exception as e:
            self._callbacks.printError("Regex extraction error: " + str(e))
            import traceback
            self._callbacks.printError(traceback.format_exc())
            return None

    def updateRequestWithToken(self, message_info):
        """Update the request in Repeater with new token"""
        self.saveConfig()

        # Get fresh token
        token = self.refreshToken()

        if not token:
            JOptionPane.showMessageDialog(None,
                "Failed to refresh token. Check extension configuration.",
                "Token Refresh Failed",
                JOptionPane.ERROR_MESSAGE)
            return

        # Update the token display in the UI
        self.token_display.setText("Token extracted successfully:\n" + token)

        # Get current request
        request = message_info.getRequest()
        request_info = self._helpers.analyzeRequest(request)
        headers = list(request_info.getHeaders())

        # Update or add authorization header
        header_updated = False
        header_line = self.header_name + ": " + self.header_prefix + token

        for i, header in enumerate(headers):
            if header.lower().startswith(self.header_name.lower() + ":"):
                headers[i] = header_line
                header_updated = True
                break

        if not header_updated:
            headers.append(header_line)

        # Rebuild request
        body_offset = request_info.getBodyOffset()
        body = request[body_offset:]
        new_request = self._helpers.buildHttpMessage(headers, body)

        # Update request in Repeater
        message_info.setRequest(new_request)

        self._callbacks.printOutput("Token updated in request!")


class MenuActionListener(ActionListener):
    def __init__(self, extender, invocation):
        self.extender = extender
        self.invocation = invocation

    def actionPerformed(self, event):
        messages = self.invocation.getSelectedMessages()
        if messages and len(messages) > 0:
            self.extender.updateRequestWithToken(messages[0])

