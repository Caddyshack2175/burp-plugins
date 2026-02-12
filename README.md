# Burp Suite HTTP Request Code Generators

A collection of Burp Suite Professional extensions written in Jython that convert HTTP requests into executable code in various languages and formats, refresh auth tokens, burp repeater handlers, and copy results from Intruder with out the need for saving them. These plugins streamline security testing workflows by allowing you to right-click on HTTP requests in Burp and instantly generate equivalent code, send multiple request to repeater, refresh authentication tokens and copy results without the need for saving them.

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
2. Navigate to **Extender ’ Extensions ’ Add**
3. Set **Extension type** to **Python**
4. Click **Select file** and choose the `.py` file you want to load
5. Click **Next**
6. Verify the extension loaded successfully by checking Burp's console for the load message

## Plugins (Simple to Advanced)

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
