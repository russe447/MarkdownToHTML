"""
secure_markdown.py - A security-hardened Markdown to HTML converter
"""

import re
import html
import urllib.parse
from typing import Set, Dict, Optional, List, Tuple
import time
from enum import Enum

class URLPolicy(Enum):
    """URL security policies"""
    STRICT = "strict"  # Only absolute URLs with safe schemes
    ALLOW_RELATIVE = "allow_relative"  # Allow same-origin relative URLs
    ALLOW_PROTOCOL_RELATIVE = "allow_protocol_relative"  # Allow //example.com URLs

class SecureMarkdownConverter:
    """
    Security-hardened Markdown to HTML converter with defense in depth.
    
    Security principles:
    1. Zero trust - assume all input is malicious
    2. Defense in depth - multiple layers of protection
    3. Fail closed - when in doubt, block
    4. No raw HTML parsing - all < and > are escaped
    5. Strict URL validation with multiple encoding checks
    6. Security headers on all external links
    7. Resource limits to prevent DoS
    """
    
    # Conservative element allowlist - only structural/semantic elements
    ALLOWED_ELEMENTS = {
        'p', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
        'strong', 'em', 'code', 'pre', 'blockquote',
        'ul', 'ol', 'li', 'a', 'br', 'hr'
    }
    
    # Only href for links with security attributes
    ALLOWED_ATTRIBUTES = {
        'a': {'href', 'rel'}  # rel is added programmatically for security
    }
    
    # Safe URL schemes only
    ALLOWED_SCHEMES = {'http', 'https', 'mailto'}
    
    # Blocked URL patterns (case-insensitive, checked after all decoding)
    BLOCKED_PATTERNS = [
        r'javascript:', r'vbscript:', r'data:', r'about:', r'chrome:',
        r'file:', r'jar:', r'resource:', r'view-source:', r'ws:', r'wss:',
        r'blob:', r'filesystem:', r'intent:', r'app:', r'chrome-extension:',
        # Also block obfuscated versions
        r'java\s*script:', r'java\nscript:', r'java\rscript:', r'java\tscript:',
        r'&#', r'\\x', r'\\u', r'%00', r'\0'  # Encoding attempts
    ]
    
    # DoS protection limits
    MAX_INPUT_SIZE = 100_000  # 100KB
    MAX_PARSE_TIME = 1.0  # 1 second
    MAX_NESTING_DEPTH = 10
    MAX_LINK_LENGTH = 2000
    MAX_ITERATIONS = 10000  # Prevent infinite loops
    
    def __init__(self, url_policy: URLPolicy = URLPolicy.STRICT):
        """
        Initialize converter with specified security policy.
        
        Args:
            url_policy: URL validation policy (default: STRICT)
        """
        self.url_policy = url_policy
        self.reset()
    
    def reset(self):
        """Reset converter state"""
        self.output = []
        self.list_stack = []
        self.nesting_depth = 0
        self.start_time = None
        self.iterations = 0
    
    def convert(self, markdown_text: str) -> str:
        """
        Convert Markdown to safe HTML with strict security controls.
        
        Args:
            markdown_text: Untrusted Markdown input
            
        Returns:
            Safe HTML string with security attributes
            
        Raises:
            ValueError: If input exceeds limits or contains malicious patterns
        """
        self.reset()
        
        # Input validation
        if not isinstance(markdown_text, str):
            raise ValueError("Input must be a string")
        
        # Input size check
        if len(markdown_text) > self.MAX_INPUT_SIZE:
            raise ValueError(f"Input exceeds maximum size of {self.MAX_INPUT_SIZE} bytes")
        
        # Check for null bytes (common in attacks)
        if '\0' in markdown_text:
            raise ValueError("Input contains null bytes")
        
        self.start_time = time.time()
        
        # Normalize line endings and split into lines
        lines = markdown_text.replace('\r\n', '\n').replace('\r', '\n').split('\n')
        
        # Process line by line
        i = 0
        while i < len(lines):
            self._check_limits()
            
            line = lines[i]
            
            # Handle code blocks first (they can contain anything)
            if line.strip().startswith('```'):
                i = self._process_code_block(lines, i)
            # Headers
            elif re.match(r'^#{1,6}\s+', line):
                self._process_header(line)
                i += 1
            # Horizontal rule
            elif re.match(r'^(\*{3,}|-{3,}|_{3,})\s*$', line):
                self.output.append('<hr>')
                i += 1
            # Blockquote
            elif line.strip().startswith('>'):
                i = self._process_blockquote(lines, i)
            # Unordered list
            elif re.match(r'^\s*[-*+]\s+', line):
                i = self._process_list(lines, i, ordered=False)
            # Ordered list
            elif re.match(r'^\s*\d+\.\s+', line):
                i = self._process_list(lines, i, ordered=True)
            # Empty line
            elif not line.strip():
                i += 1
            # Regular paragraph
            else:
                self._process_paragraph(line)
                i += 1
        
        return '\n'.join(self.output)
    
    def _check_limits(self):
        """Check resource limits"""
        self.iterations += 1
        if self.iterations > self.MAX_ITERATIONS:
            raise ValueError("Maximum iteration limit exceeded")
        
        if time.time() - self.start_time > self.MAX_PARSE_TIME:
            raise ValueError("Parsing timeout exceeded")
    
    def _escape_html(self, text: str) -> str:
        """Escape HTML entities to prevent XSS"""
        # Use html.escape with quote=True to escape quotes as well
        return html.escape(text, quote=True)
    
    def _deep_url_decode(self, url: str, max_depth: int = 5) -> str:
        """
        Recursively decode URL to catch multi-encoded attacks.
        
        Args:
            url: URL to decode
            max_depth: Maximum decode iterations
            
        Returns:
            Fully decoded URL
        """
        decoded = url
        for _ in range(max_depth):
            try:
                new_decoded = urllib.parse.unquote(decoded)
                # Also decode HTML entities
                new_decoded = html.unescape(new_decoded)
                if new_decoded == decoded:
                    break
                decoded = new_decoded
            except:
                break
        return decoded
    
    def _is_url_blocked(self, url: str) -> bool:
        """
        Check if URL matches any blocked patterns.
        
        Performs multiple decoding passes to catch obfuscated attacks.
        """
        # Check original URL
        urls_to_check = [url.lower()]
        
        # Add decoded versions
        urls_to_check.append(self._deep_url_decode(url).lower())
        
        # Check with spaces removed
        urls_to_check.append(re.sub(r'\s+', '', url.lower()))
        
        # Check hex-decoded version
        try:
            hex_decoded = bytes.fromhex(re.sub(r'[^0-9a-fA-F]', '', url)).decode('utf-8', errors='ignore')
            urls_to_check.append(hex_decoded.lower())
        except:
            pass
        
        # Check all versions against blocked patterns
        for check_url in urls_to_check:
            for pattern in self.BLOCKED_PATTERNS:
                if re.search(pattern, check_url, re.IGNORECASE):
                    return True
        
        return False
    
    def _sanitize_url(self, url: str) -> Optional[str]:
        """
        Sanitize URLs with strict security validation.
        
        Returns None for any unsafe URLs.
        """
        # Limit URL length
        if len(url) > self.MAX_LINK_LENGTH:
            return None
        
        # Check for blocked patterns first (before parsing)
        if self._is_url_blocked(url):
            return None
        
        # Strip whitespace and control characters
        url = ''.join(c for c in url.strip() if ord(c) >= 32)
        
        # Parse URL
        try:
            parsed = urllib.parse.urlparse(url)
        except:
            return None
        
        scheme = parsed.scheme.lower()
        
        # Handle based on policy
        if self.url_policy == URLPolicy.STRICT:
            # Only allow absolute URLs with safe schemes
            if scheme not in self.ALLOWED_SCHEMES:
                return None
        
        elif self.url_policy == URLPolicy.ALLOW_RELATIVE:
            # Allow relative URLs starting with /
            if not scheme and url.startswith('/') and not url.startswith('//'):
                # Ensure no encoded attacks in path
                if self._is_url_blocked(url):
                    return None
                return self._escape_html(url)
            elif scheme not in self.ALLOWED_SCHEMES:
                return None
        
        elif self.url_policy == URLPolicy.ALLOW_PROTOCOL_RELATIVE:
            # Allow protocol-relative URLs
            if not scheme and url.startswith('//'):
                # Validate the host part
                try:
                    test_url = 'http:' + url
                    test_parsed = urllib.parse.urlparse(test_url)
                    if not test_parsed.netloc:
                        return None
                except:
                    return None
            elif not scheme and url.startswith('/') and not url.startswith('//'):
                # Same-origin relative
                pass
            elif scheme and scheme not in self.ALLOWED_SCHEMES:
                return None
        
        # Final check on decoded URL
        final_decoded = self._deep_url_decode(url)
        if self._is_url_blocked(final_decoded):
            return None
        
        # Escape for HTML attribute
        return self._escape_html(url)
    
    def _create_safe_link(self, text: str, url: str) -> str:
        """
        Create a safe link with security attributes.
        
        Args:
            text: Link text (already escaped)
            url: Sanitized URL (already escaped)
            
        Returns:
            Safe HTML link with security attributes
        """
        # Add security attributes to all links
        # noopener: Prevents window.opener access
        # noreferrer: Prevents referrer leaking
        # nofollow: Prevents SEO abuse
        return f'<a href="{url}" rel="noopener noreferrer nofollow">{text}</a>'
    
    def _process_inline(self, text: str) -> str:
        """Process inline Markdown elements with security focus"""
        # Escape HTML first - this is critical
        text = self._escape_html(text)
        
        # Code (backticks) - process first to avoid conflicts
        # Use non-greedy matching to prevent ReDoS
        text = re.sub(r'`([^`]+?)`', r'<code>\1</code>', text)
        
        # Bold (** or __) - non-greedy
        text = re.sub(r'\*\*([^*]+?)\*\*', r'<strong>\1</strong>', text)
        text = re.sub(r'__([^_]+?)__', r'<strong>\1</strong>', text)
        
        # Italic (* or _) - non-greedy
        text = re.sub(r'\*([^*]+?)\*', r'<em>\1</em>', text)
        text = re.sub(r'_([^_]+?)_', r'<em>\1</em>', text)
        
        # Links [text](url)
        def replace_link(match):
            link_text = match.group(1)
            url = match.group(2)
            safe_url = self._sanitize_url(url)
            if safe_url:
                return self._create_safe_link(link_text, safe_url)
            else:
                # If URL is unsafe, just show the text
                return link_text
        
        # Non-greedy link matching
        text = re.sub(r'\[([^\]]+?)\]\(([^)]+?)\)', replace_link, text)
        
        # Line breaks (two spaces at end of line)
        text = re.sub(r'  $', '<br>', text)
        
        return text
    
    def _process_header(self, line: str):
        """Process header lines"""
        match = re.match(r'^(#{1,6})\s+(.+)$', line)
        if match:
            level = len(match.group(1))
            content = self._process_inline(match.group(2))
            self.output.append(f'<h{level}>{content}</h{level}>')
    
    def _process_paragraph(self, line: str):
        """Process paragraph text"""
        if line.strip():
            content = self._process_inline(line)
            self.output.append(f'<p>{content}</p>')
    
    def _process_code_block(self, lines: List[str], start_idx: int) -> int:
        """Process code blocks with triple backticks"""
        i = start_idx + 1
        code_lines = []
        
        while i < len(lines) and i - start_idx < 1000:  # Limit code block size
            if lines[i].strip().startswith('```'):
                # Found closing backticks
                if code_lines:
                    # Escape everything in code blocks
                    escaped_code = self._escape_html('\n'.join(code_lines))
                    self.output.append(f'<pre><code>{escaped_code}</code></pre>')
                return i + 1
            code_lines.append(lines[i])
            i += 1
        
        # No closing found, treat as regular text
        self._process_paragraph(lines[start_idx])
        return start_idx + 1
    
    def _process_blockquote(self, lines: List[str], start_idx: int) -> int:
        """Process blockquote lines"""
        quote_lines = []
        i = start_idx
        
        while i < len(lines) and lines[i].strip().startswith('>'):
            # Remove the > and optional space
            content = re.sub(r'^>\s?', '', lines[i])
            quote_lines.append(content)
            i += 1
        
        if quote_lines:
            content = self._process_inline(' '.join(quote_lines))
            self.output.append(f'<blockquote>{content}</blockquote>')
        
        return i
    
    def _process_list(self, lines: List[str], start_idx: int, ordered: bool) -> int:
        """Process list items with nesting protection"""
        if self.nesting_depth >= self.MAX_NESTING_DEPTH:
            # Prevent deep nesting attacks
            return start_idx + 1
        
        self.nesting_depth += 1
        list_tag = 'ol' if ordered else 'ul'
        self.output.append(f'<{list_tag}>')
        
        i = start_idx
        pattern = r'^\s*\d+\.\s+(.+)$' if ordered else r'^\s*[-*+]\s+(.+)$'
        
        items_processed = 0
        max_items = 1000  # Prevent huge lists
        
        while i < len(lines) and items_processed < max_items:
            match = re.match(pattern, lines[i])
            if match:
                content = self._process_inline(match.group(1))
                self.output.append(f'<li>{content}</li>')
                i += 1
                items_processed += 1
            elif not lines[i].strip():
                # Empty line ends the list
                break
            else:
                # Line doesn't match list pattern
                break
        
        self.output.append(f'</{list_tag}>')
        self.nesting_depth -= 1
        return i


# Convenience functions with different security policies
def markdown_to_html(markdown_text: str, url_policy: URLPolicy = URLPolicy.STRICT) -> str:
    """
    Convert untrusted Markdown to safe HTML.
    
    Args:
        markdown_text: Untrusted Markdown input
        url_policy: URL security policy (default: STRICT)
        
    Returns:
        Safe HTML string with security attributes
    """
    converter = SecureMarkdownConverter(url_policy=url_policy)
    return converter.convert(markdown_text)