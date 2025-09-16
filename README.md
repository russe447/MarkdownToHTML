# Secure Markdown Converter

A security-hardened Markdown to HTML converter designed for processing untrusted user input with comprehensive XSS protection and DoS prevention.

## Overview

This converter implements a **zero-trust security model** where all input is treated as potentially malicious. It provides safe HTML output while maintaining Markdown functionality for legitimate content.

## Key Security Features

### 🛡️ XSS Prevention
- **Complete HTML Escaping**: All raw HTML is escaped by default - no `<script>`, `<img>`, or other executable elements
- **Strict Element Allowlist**: Only 12 safe HTML elements are allowed (`p`, `h1-h6`, `strong`, `em`, `code`, `pre`, `blockquote`, `ul`, `ol`, `li`, `a`, `br`, `hr`)
- **No Event Handlers**: Prevents `onclick`, `onerror`, `onload` and other dangerous attributes
- **Security Attributes**: All links automatically get `rel="noopener noreferrer nofollow"`

### 🔗 URL Security
- **Multi-Layer URL Validation**: 
  - Percent-decoding (up to 5 levels deep)
  - HTML entity decoding
  - Hex stream decoding
  - Control character stripping
- **Comprehensive Blocklist**: Blocks `javascript:`, `data:`, `vbscript:`, `file:`, `blob:`, `chrome:`, and 15+ other dangerous schemes
- **Policy-Based Control**: Three security levels:
  - **STRICT**: Only HTTPS and mailto URLs
  - **ALLOW_RELATIVE**: Adds same-origin relative URLs (`/path`)
  - **ALLOW_PROTOCOL_RELATIVE**: Adds protocol-relative URLs (`//domain.com`)

### 🚫 DoS Protection
- **Input Size Limits**: 100KB maximum input size
- **Parse Timeouts**: 1-second maximum processing time
- **Iteration Limits**: Prevents infinite loops
- **Nesting Depth Limits**: Maximum 10 levels of nested lists
- **URL Length Limits**: 2000 character maximum URL length
- **List Item Limits**: Maximum 1000 list items per document

### 🔍 Advanced Attack Detection
- **Obfuscated JavaScript**: Detects `javascript%3A`, `&#106;&#97;&#118;&#97;`, `java\nscript:`, etc.
- **Mixed Case Bypass**: Blocks `JaVaScRiPt:`, `JAVASCRIPT:`, etc.
- **Whitespace Injection**: Prevents `java script:`, `java\tscript:`, etc.
- **Null Byte Injection**: Rejects input containing null bytes
- **ReDoS Prevention**: Non-greedy regex patterns with length limits

## Usage

### Basic Usage
```python
from secure_markdown import markdown_to_html

# Convert with default STRICT policy (HTTPS only)
html = markdown_to_html("# Hello World\nThis is **safe** content.")
```

### URL Policy Options
```python
from secure_markdown import markdown_to_html, URLPolicy

# STRICT: Only HTTPS and mailto (default)
html = markdown_to_html(md, URLPolicy.STRICT)

# ALLOW_RELATIVE: Adds same-origin relative URLs
html = markdown_to_html(md, URLPolicy.ALLOW_RELATIVE)

# ALLOW_PROTOCOL_RELATIVE: Adds protocol-relative URLs
html = markdown_to_html(md, URLPolicy.ALLOW_PROTOCOL_RELATIVE)
```

### Advanced Usage
```python
from secure_markdown import SecureMarkdownConverter, URLPolicy

converter = SecureMarkdownConverter(url_policy=URLPolicy.STRICT)
html = converter.convert(markdown_text)
```

## Supported Markdown Features

- **Headers**: `# H1` through `###### H6`
- **Emphasis**: `*italic*`, `**bold**`, `_italic_`, `__bold__`
- **Code**: `` `inline code` `` and ``` fenced code blocks ```
- **Lists**: Ordered (`1. item`) and unordered (`- item`)
- **Blockquotes**: `> quoted text`
- **Links**: `[text](url)` with security validation
- **Horizontal Rules**: `---`, `***`, `___`

## Security Guarantees

### ✅ What This Converter Protects Against

- **XSS Attacks**: Script injection, event handler injection, CSS injection
- **URL-Based Attacks**: JavaScript URLs, data URLs, file system access
- **DoS Attacks**: Large inputs, deep nesting, infinite loops, ReDoS
- **Obfuscation Attacks**: Encoded JavaScript, mixed case, whitespace injection
- **Protocol Confusion**: Dangerous URL schemes, protocol-relative attacks

### ❌ What This Converter Does NOT Support

- **Images**: No `<img>` tags (security risk)
- **Raw HTML**: All HTML is escaped as text
- **Tables**: Not implemented (complexity vs security trade-off)
- **Strikethrough**: Not implemented (minimal security impact)
- **Task Lists**: Not implemented (minimal security impact)

## Examples

### Safe Input
```markdown
# Welcome
This is **bold** and *italic* text.

- List item 1
- List item 2

[Safe Link](https://example.com)
```

**Output:**
```html
<h1>Welcome</h1>
<p>This is <strong>bold</strong> and <em>italic</em> text.</p>
<ul>
<li>List item 1</li>
<li>List item 2</li>
</ul>
<p><a href="https://example.com" rel="noopener noreferrer nofollow">Safe Link</a></p>
```

### Malicious Input (Blocked)
```markdown
<script>alert('XSS')</script>
[Click me](javascript:alert(1))
<img src=x onerror=alert(1)>
```

**Output:**
```html
&lt;script&gt;alert('XSS')&lt;/script&gt;
Click me
&lt;img src=x onerror=alert(1)&gt;
```

## Performance

- **Input Limit**: 100KB maximum
- **Processing Time**: < 1 second for typical inputs
- **Memory Usage**: Minimal - processes line by line
- **CPU Usage**: Optimized regex patterns prevent ReDoS

## Testing

Run the comprehensive test suite:

```bash
python -m pytest test_secure_markdown.py -v
```

The test suite includes:
- 400+ test cases covering XSS prevention
- DoS protection validation
- URL policy testing
- Obfuscated attack detection
- Edge case handling

## Security Philosophy

This converter follows the principle of **"secure by default"**:

1. **Zero Trust**: Assume all input is malicious
2. **Defense in Depth**: Multiple layers of protection
3. **Fail Closed**: When in doubt, block the content
4. **Minimal Attack Surface**: Only essential features are supported
5. **Explicit Security**: Security attributes are added automatically

## License

This project is designed for security-critical applications where user input must be safely converted to HTML without introducing vulnerabilities.

## Contributing

When contributing, please ensure:
- All security tests pass
- New features don't expand the attack surface
- Performance remains acceptable for large inputs
- Security documentation is updated
