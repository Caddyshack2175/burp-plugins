# Burp Suite Extensions Collection

A comprehensive collection of Burp Suite Professional extensions written in Jython that streamline security testing workflows. These plugins include:
- **Code Generators**: Convert HTTP requests into executable code in various languages (Python, Go)
- **Workflow Utilities**: Send multiple requests to Repeater, refresh authentication tokens, and copy Intruder results
- **Token Management**: Automatically refresh and update authentication tokens in Repeater

Right-click on HTTP requests in Burp to instantly generate code, manage authentication tokens, batch-send to Repeater, or export Intruder results.

## Overview

All plugins integrate seamlessly into Burp Suite's context menu and automatically:
- Parse HTTP requests (method, URL, headers, cookies, body)
- Filter out headers that are handled automatically by HTTP clients
- Handle different content types (JSON, XML, URL-encoded, raw)
- Copy generated code to your clipboard
- Print the code to Burp's console

**Origin**: These plugins were inspired by and built upon the foundation of `curlit.py`, which generates curl commands from Burp requests.

## Installation

1. Open Burp Suite
2. Navigate to **Extender ' Extensions ' Add**
3. Set **Extension type** to **Python**
4. Click **Select file** and choose the `.py` file you want to load
5. Click **Next**
6. Verify the extension loaded successfully by checking Burp's console for the load message

## Plugin Index

### Code Generators
1. **requestsit.py** - Generate Python `requests` library code
2. **goit.py** - Generate complete Go programs
3. **gocurl.py** - Generate Go programs with curl-style output
4. **gofunc.py** - Generate reusable Go functions
5. **sequenceit.py** - Generate Python scripts for multi-request sequences
6. **gosequence.py** - Generate Go programs for multi-request sequences

### Workflow & Utilities
7. **SendMultipleToRepeater.py** - Batch send requests to Repeater
8. **SendMultipleToRepeaterCustomHeader.py** - Batch send with header customization
9. **IntruderResultsCopier.py** - Export Intruder results to clipboard
10. **TokenRefresher.py** - Auto-refresh authentication tokens in Repeater

## Code Generator Plugins (Simple to Advanced)

These plugins convert HTTP requests into executable code in various programming languages.

### 1. requestsit.py - Python Requests Generator

**Menu Item**: `requestsit`
**Difficulty**: Basic
**Use Case**: Quick Python scripts for API testing and automation

Generates a complete Python script using the popular `requests` library. Perfect for:
- Testing APIs outside of Burp
- Creating quick proof-of-concept scripts
- Automating repeated requests

**Example Output**:
```python
import requests

headers = {
    'Content-Type': 'application/json',
    'Authorization': 'Bearer token123',
}

cookies = {
    'session': 'abc123',
}

response = requests.post(
    'https://api.example.com/users',
    headers=headers,
    cookies=cookies,
    json={"name": "John", "email": "john@example.com"}
)

print(response.status_code)
print(response.text)
```

**Key Features**:
- Uses `json=` parameter for JSON requests
- Uses `data=` parameter for other content types
- Automatically filters headers like `Content-Length`, `Host`, `Connection`, `Accept-Encoding`

---

### 2. goit.py - Go Full Program Generator

**Menu Item**: `goit`
**Difficulty**: Basic
**Use Case**: Creating standalone Go programs for request execution

Generates a complete, runnable Go program with full error handling. Ideal for:
- Creating standalone testing tools
- Learning Go HTTP client usage
- Building custom security testing utilities

**Example Output**:
```go
package main

import (
	"fmt"
	"io"
	"net/http"
	"strings"
)

func main() {
	payload := strings.NewReader("{\"username\":\"admin\"}")

	req, err := http.NewRequest("POST", "https://example.com/login", payload)
	if err != nil {
		fmt.Println("Error creating request:", err)
		return
	}

	req.Header.Add("Content-Type", "application/json")

	req.AddCookie(&http.Cookie{Name: "session", Value: "xyz789"})

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Println("Error executing request:", err)
		return
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		fmt.Println("Error reading response:", err)
		return
	}

	fmt.Println("Status:", resp.Status)
	fmt.Println("Body:", string(body))
}
```

**Key Features**:
- Complete `main()` function ready to compile and run
- Proper error handling throughout
- Prints status and response body

---

### 3. gocurl.py - Go with curl-style Output

**Menu Item**: `gocurl`
**Difficulty**: Intermediate
**Use Case**: Mimicking curl's verbose output format in Go

Generates a Go program with a custom `printResponse()` helper function that formats output similar to curl's `-i` flag. Perfect for:
- Debugging HTTP responses
- Viewing full response details (status, headers, body)
- Creating curl-like tools in Go

**Example Output**:
```go
package main

import (
	"fmt"
	"io"
	"net/http"
	"strings"
)

func printResponse(resp *http.Response) {
	fmt.Println("HTTP/" + resp.Proto + " " + resp.Status)
	for key, values := range resp.Header {
		for _, value := range values {
			fmt.Printf("%s: %s\n", key, value)
		}
	}
	fmt.Println()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		fmt.Println("Error reading response body:", err)
		return
	}
	fmt.Println(string(body))
}

func main() {
	req, err := http.NewRequest("GET", "https://example.com/api/data", nil)
	if err != nil {
		fmt.Println("Error creating request:", err)
		return
	}

	req.Header.Add("User-Agent", "Mozilla/5.0")

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Println("Error executing request:", err)
		return
	}
	defer resp.Body.Close()

	printResponse(resp)
}
```

**Key Features**:
- curl-style output format
- Displays HTTP version, status, all headers, and body
- Reusable `printResponse()` function

---

### 4. gofunc.py - Go Function Generator

**Menu Item**: `gofunc`
**Difficulty**: Intermediate
**Use Case**: Creating reusable Go functions for integration into larger projects

Generates a standalone Go function (without `main()`) that returns `(*http.Response, error)`. Ideal for:
- Building libraries of HTTP requests
- Integrating into existing Go codebases
- Creating modular, testable request functions

**Example Output**:
```go
// Required imports:
// import (
//     "io"
//     "net/http"
//     "strings"
// )

func postApiUsersCreate() (*http.Response, error) {
	payload := strings.NewReader("{\"role\":\"admin\"}")

	req, err := http.NewRequest("POST", "https://example.com/api/users/create", payload)
	if err != nil {
		return nil, err
	}

	req.Header.Add("Content-Type", "application/json")
	req.Header.Add("Authorization", "Bearer token456")

	req.AddCookie(&http.Cookie{Name: "session", Value: "abc123"})

	client := &http.Client{}
	return client.Do(req)
}
```

**Key Features**:
- Auto-generated function names based on URL path and method
- Function naming pattern: `{method}{PathSegments}` (e.g., `getApiUsers`, `postLoginAuthenticate`)
- Returns standard Go error pattern for easy integration
- Includes commented import list at the top

---

### 5. sequenceit.py - Python Multi-Request Executor

**Menu Item**: `sequenceit`
**Difficulty**: Advanced
**Use Case**: Executing multiple HTTP requests in sequence

Processes **multiple selected requests** from Burp history and generates a Python script that executes them in order. Perfect for:
- Replaying multi-step workflows
- Testing authentication flows (login ’ access protected resource)
- Automating complex test scenarios

**Usage**: Select multiple requests in Burp (hold Ctrl/Cmd and click), then right-click and choose `sequenceit`.

**Example Output**:
```python
import requests
import json

# Sequential execution of 3 requests

# Request 1: POST https://example.com/login
headers_1 = {
    'Content-Type': 'application/json',
}

response_1 = requests.post(
    'https://example.com/login',
    headers=headers_1,
    json={"username": "admin", "password": "pass123"}
)
print(f'Request 1: {response_1.status_code}')

# Request 2: GET https://example.com/api/profile
headers_2 = {
    'Authorization': 'Bearer token789',
}

cookies_2 = {
    'session': 'xyz456',
}

response_2 = requests.get(
    'https://example.com/api/profile',
    headers=headers_2,
    cookies=cookies_2
)
print(f'Request 2: {response_2.status_code}')

# Request 3: POST https://example.com/api/data
headers_3 = {
    'Content-Type': 'application/json',
}

response_3 = requests.post(
    'https://example.com/api/data',
    headers=headers_3,
    json={"action": "update"}
)
print(f'Request 3: {response_3.status_code}')

# All requests completed
print('\nAll 3 requests completed successfully')
```

**Key Features**:
- Handles multiple requests in selection order
- Each request gets numbered variables (headers_1, response_1, etc.)
- Progress tracking with status code printing
- Complete script ready to run

---

### 6. gosequence.py - Go Request Sequence with Struct Pattern

**Menu Item**: `gosequence`
**Difficulty**: Advanced
**Use Case**: Professional-grade Go programs for executing request sequences

Generates a sophisticated Go program using object-oriented patterns to execute multiple requests. Features a `RequestSequence` struct with method-based execution. Perfect for:
- Building robust testing frameworks
- Creating production-quality HTTP testing tools
- Learning advanced Go patterns for HTTP workflows

**Usage**: Select multiple requests in Burp (hold Ctrl/Cmd and click), then right-click and choose `gosequence`.

**Example Output**:
```go
package main

import (
	"fmt"
	"io"
	"net/http"
	"strings"
)

// RequestFunc is a function that executes an HTTP request
type RequestFunc func() (*http.Response, error)

// RequestSequence holds a sequence of HTTP requests to execute
type RequestSequence struct {
	Requests []RequestFunc
}

// NewRequestSequence creates a new request sequence
func NewRequestSequence() *RequestSequence {
	return &RequestSequence{
		Requests: make([]RequestFunc, 0),
	}
}

// Add adds a request function to the sequence
func (rs *RequestSequence) Add(reqFunc RequestFunc) {
	rs.Requests = append(rs.Requests, reqFunc)
}

// Execute runs all requests in sequence until the queue is empty
func (rs *RequestSequence) Execute() error {
	fmt.Printf("Executing %d requests in sequence...\n\n", len(rs.Requests))

	for i, reqFunc := range rs.Requests {
		fmt.Printf("[%d/%d] Executing request...\n", i+1, len(rs.Requests))

		resp, err := reqFunc()
		if err != nil {
			fmt.Printf("[%d/%d] Error: %v\n\n", i+1, len(rs.Requests), err)
			return err
		}

		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		fmt.Printf("[%d/%d] Status: %s\n", i+1, len(rs.Requests), resp.Status)
		fmt.Printf("[%d/%d] Body Length: %d bytes\n\n", i+1, len(rs.Requests), len(body))
	}

	fmt.Println("All requests completed successfully!")
	return nil
}

// postApiLoginRequest1 executes: POST https://example.com/api/login
func postApiLoginRequest1() (*http.Response, error) {
	payload := strings.NewReader("{\"username\":\"admin\"}")
	req, err := http.NewRequest("POST", "https://example.com/api/login", payload)
	if err != nil {
		return nil, err
	}

	req.Header.Add("Content-Type", "application/json")

	req.Header.Add("Cookie", "tracking=abc123")

	client := &http.Client{}
	return client.Do(req)
}

// getApiDataRequest2 executes: GET https://example.com/api/data
func getApiDataRequest2() (*http.Response, error) {
	req, err := http.NewRequest("GET", "https://example.com/api/data", nil)
	if err != nil {
		return nil, err
	}

	req.Header.Add("Authorization", "Bearer token456")

	client := &http.Client{}
	return client.Do(req)
}

func main() {
	// Create a new request sequence
	seq := NewRequestSequence()

	// Add all requests to the sequence
	seq.Add(postApiLoginRequest1)
	seq.Add(getApiDataRequest2)

	// Execute all requests in order
	if err := seq.Execute(); err != nil {
		fmt.Println("Sequence execution failed:", err)
	}
}
```

**Key Features**:
- **Struct-based architecture**: `RequestSequence` struct manages request queue
- **Type alias**: `RequestFunc` type for clean function signatures
- **Auto-generated function names**: Pattern `{method}{PathSegments}Request{index}`
- **Progress tracking**: Detailed output for each request with index numbers
- **Cookie handling**: Uses `Cookie` header instead of `AddCookie()` to avoid Go's strict cookie value validation
- **Error handling**: Stops execution on first error
- **Clean separation**: Each request is a standalone, testable function

---

## Workflow & Utility Plugins

These plugins enhance your Burp Suite workflow by automating common tasks and managing authentication tokens.

### 7. SendMultipleToRepeater.py - Batch Send to Repeater

**Menu Item**: `Send to Repeater (Multiple)`
**Difficulty**: Basic
**Use Case**: Quickly send multiple requests to Repeater for manual testing

Sends multiple selected requests from Burp history, proxy, or site map to individual Repeater tabs. Perfect for:
- Batch-testing multiple endpoints
- Comparing responses across similar requests
- Setting up multiple requests for manual manipulation

**Usage**:
1. Select multiple requests in Burp (hold Ctrl/Cmd and click)
2. Right-click and choose `Send to Repeater (Multiple)`
3. Each request opens in its own Repeater tab with a descriptive name based on the URL path

**Key Features**:
- Works in Proxy History, Target Site Map, Intruder Results, and Search Results
- Auto-generates tab names from URL paths (truncates long paths)
- Handles HTTPS/HTTP automatically
- Preserves all headers, cookies, and request body

---

### 8. SendMultipleToRepeaterCustomHeader.py - Batch Send with Header Modification

**Menu Item**: `Send to Repeater (Multiple + Custom Headers)`
**Difficulty**: Intermediate
**Use Case**: Send multiple requests to Repeater with custom header modifications

Extended version of SendMultipleToRepeater that allows you to add, modify, or remove headers before sending to Repeater. Perfect for:
- Testing with different authentication tokens
- Adding custom headers to multiple requests
- Removing problematic headers (e.g., security headers)
- A/B testing with different User-Agent strings

**Usage**:
1. Select multiple requests in Burp (hold Ctrl/Cmd and click)
2. Right-click and choose `Send to Repeater (Multiple + Custom Headers)`
3. In the dialog:
   - **Add/Modify Headers**: Enter headers in `Header-Name: value` format (one per line)
   - **Remove Headers**: Enter header names to remove (one per line)
4. Click OK to send all requests with modifications

**Example Dialog Input**:
```
Add/Modify Headers:
Authorization: Bearer new-token-here
X-Custom-Header: test-value
User-Agent: Custom-Agent/1.0

Remove Headers:
X-Forwarded-For
Cookie
```

**Key Features**:
- Interactive dialog for header customization
- Add new headers or modify existing ones
- Remove unwanted headers (case-insensitive matching)
- All modifications applied to every selected request
- Same tab-naming and protocol handling as basic version

---

### 9. IntruderResultsCopier.py - Export Intruder Results

**Menu Item**: `Copy to Clipboard` (submenu with multiple options)
**Difficulty**: Basic
**Use Case**: Extract and analyze Intruder attack results without saving files

Copies Intruder attack results directly to clipboard in various formats. Perfect for:
- Quickly extracting payloads that triggered interesting responses
- Exporting results to spreadsheets or analysis tools
- Sharing specific results with team members
- Documenting findings without manual copy-paste

**Usage**:
1. Run an Intruder attack
2. Select result rows you want to export (hold Ctrl/Cmd for multiple)
3. Right-click and choose `Copy to Clipboard`, then select format:
   - **Copy Payloads**: Just the payloads used
   - **Copy Status Codes**: HTTP status codes only
   - **Copy Response Lengths**: Response sizes in bytes
   - **Copy URLs**: Full URLs for each request
   - **Copy as TSV**: Tab-separated (Payload, Status, Length)
   - **Copy as CSV**: Comma-separated with quotes (Payload, Status, Length)

**Example Output (TSV)**:
```
admin'	200	1543
admin"	500	89
admin' OR '1'='1	200	1543
admin' --	403	234
```

**Example Output (CSV)**:
```
"admin'", 200, 1543
"admin""", 500, 89
"admin' OR '1'='1", 200, 1543
"admin' --", 403, 234
```

**Key Features**:
- Multiple export formats (payloads, status, length, URL, TSV, CSV)
- Works with selected rows only
- Handles CSV escaping (quotes in payloads)
- Preview in Burp console
- No file I/O required - direct clipboard copy

---

### 10. TokenRefresher.py - Automatic Token Management

**Menu Item**: `Token Refresher` (context menu in Repeater)
**Tab**: Adds a "Token Refresher" tab to Burp Suite
**Difficulty**: Advanced
**Use Case**: Automatically refresh authentication tokens for expired sessions

Automatically executes an authentication request, extracts the token, and updates the Authorization header in your Repeater request. Perfect for:
- Testing APIs with short-lived tokens
- Avoiding manual token copy-paste
- Maintaining active sessions during long testing sessions
- Testing with frequently rotating credentials

**Configuration** (in Token Refresher tab):

1. **Authentication Request**: Paste raw HTTP request that returns a token
   ```
   POST /api/auth/login HTTP/1.1
   Host: api.example.com
   Content-Type: application/json

   {"username":"testuser","password":"testpass"}
   ```

2. **Extraction Method**: Choose `json` or `regex`
   - JSON: Use dot notation (e.g., `access_token` or `data.token`)
   - Regex: Use regex pattern (e.g., `"token":"([^"]+)"`)

3. **Extraction Pattern**: The JSON key path or regex pattern

4. **Token Location**: `header` (updates request header) or `body` (future use)

5. **Header Name**: The header to update (default: `Authorization`)

6. **Header Prefix**: Text before token (default: `Bearer `)

**Workflow**:
1. Configure the plugin in the "Token Refresher" tab
2. Click "Test Token Extraction" to verify configuration
3. In Repeater, right-click and select `Token Refresher`
4. Plugin executes auth request, extracts token, and updates your current request
5. Send your updated request with fresh token

**Example Configuration**:
```
Extraction Method: json
Extraction Pattern: access_token
Token Location: header
Header Name: Authorization
Header Prefix: Bearer
```

**Result in Repeater**:
```
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
```

**Key Features**:
- Full GUI configuration tab in Burp Suite
- Test token extraction before use
- Supports JSON path (dot notation) and regex extraction
- Real-time response preview for debugging
- Automatic header injection/replacement
- Works only in Repeater (safety feature)
- Detailed logging to Burp console

---

## Usage Tips

### Basic Workflow

1. Capture HTTP traffic in Burp Suite (Proxy, Repeater, or History)
2. Right-click on any request
3. Select the appropriate menu item (`requestsit`, `goit`, `gofunc`, etc.)
4. Generated code is automatically copied to your clipboard
5. Paste into your editor and run/modify as needed

### Multi-Request Selection (sequenceit.py & gosequence.py)

1. Navigate to Burp's **Proxy ’ HTTP history** or **Target ’ Site map**
2. Hold **Ctrl** (Windows/Linux) or **Cmd** (Mac) and click to select multiple requests
3. Right-click on any selected request
4. Choose `sequenceit` or `gosequence`
5. Requests will be processed in the order you see them in the Burp interface

### Content Type Handling

All plugins automatically detect and handle:
- **JSON**: Parses and re-serializes to ensure validity
- **URL-encoded**: Extracts form parameters
- **XML**: Formats and minifies
- **Raw/Binary**: Passes through as-is with proper escaping

## Technical Details

### Architecture

All extensions implement the same Burp API interfaces:
- `IBurpExtender` - Main extension interface
- `IContextMenuFactory` - Adds context menu items
- `ActionListener` - Handles menu item clicks

### Header Blacklisting

Headers that HTTP clients handle automatically are filtered out:
- **Python plugins**: `Content-Length`, `Host`, `Connection`, `Accept-Encoding`
- **Go plugins**: `Content-Length`, `Host`, `Connection`

### Cookie Handling

- **goit.py, gofunc.py, gocurl.py**: Use `req.AddCookie()` with individual `http.Cookie` structs
- **gosequence.py**: Sets entire `Cookie` header as string to avoid Go's strict cookie value validation (handles special characters better)

### Escaping Strategy

- **Go plugins**: Escape backslashes, quotes, newlines, carriage returns, tabs in request bodies
- **Python plugins**: Escape single quotes using `replace("'", "\\'")`

## Troubleshooting

### Extension Not Loading

- Ensure Jython standalone JAR is configured in Burp (Extender ’ Options ’ Python Environment)
- Check Burp's **Extender ’ Output** and **Errors** tabs for details
- Verify you selected "Python" as the extension type

### Menu Item Not Appearing

- Ensure you're right-clicking on an HTTP request (not response)
- Check that the extension loaded successfully in Burp's console
- Try reloading the extension

### Generated Code Has Errors

- Verify the original request in Burp is valid
- Check for special characters in headers/cookies that may need additional escaping
- For Go code, ensure you have the required imports

## Contributing

Suggestions and improvements are welcome! When modifying plugins:
1. Maintain the existing architecture pattern
2. Update the blacklist if needed for your use case
3. Test with various content types (JSON, XML, URL-encoded, raw)
4. Ensure proper escaping of special characters

## License

These plugins are provided as-is for security testing and educational purposes.

## Credits

Original inspiration: **curlit.py** - the foundation upon which all other plugins were built.
