"""
test_secure_markdown.py - Comprehensive security tests for Markdown converter
"""

import pytest
from secure_markdown import SecureMarkdownConverter, markdown_to_html, URLPolicy

class TestBasicRendering:
    """Test that benign Markdown renders correctly"""
    
    def test_headers(self):
        md = """# Header 1
## Header 2
### Header 3"""
        html = markdown_to_html(md)
        assert '<h1>Header 1</h1>' in html
        assert '<h2>Header 2</h2>' in html
        assert '<h3>Header 3</h3>' in html
    
    def test_emphasis(self):
        md = "This is *italic* and **bold** text"
        html = markdown_to_html(md)
        assert '<em>italic</em>' in html
        assert '<strong>bold</strong>' in html
    
    def test_code(self):
        md = "Inline `code` and block:\n```\nprint('hello')\n```"
        html = markdown_to_html(md)
        assert '<code>code</code>' in html
        assert "<pre><code>print(&#x27;hello&#x27;)</code></pre>" in html
    
    def test_safe_links_have_security_attributes(self):
        """All links must have security attributes"""
        md = "[Google](https://google.com)"
        html = markdown_to_html(md)
        assert '<a href="https://google.com" rel="noopener noreferrer nofollow">Google</a>' in html
        # Verify all three security attributes are present
        assert 'rel="noopener noreferrer nofollow"' in html
    
    def test_lists(self):
        md = """- Item 1
- Item 2

1. First
2. Second"""
        html = markdown_to_html(md)
        assert '<ul>' in html
        assert '<li>Item 1</li>' in html
        assert '<ol>' in html
        assert '<li>First</li>' in html


class TestXSSPrevention:
    """Test XSS attack vector neutralization"""
    
    def test_script_tags_escaped(self):
        """Script tags should be escaped, not executed"""
        attacks = [
            "<script>alert('XSS')</script>",
            "<SCRIPT>alert('XSS')</SCRIPT>",
            "<<script>alert('XSS');//<</script>",
            "<script src='evil.js'></script>",
        ]
        for attack in attacks:
            html = markdown_to_html(attack)
            # Check that script tags are escaped
            assert '<script' not in html
            assert '&lt;script' in html or '&lt;&lt;script' in html
    
    def test_event_handlers_escaped(self):
        """Event handlers in raw HTML should be escaped"""
        attacks = [
            '<img src=x onerror="alert(\'XSS\')">',
            '<body onload=alert(1)>',
            '<div onclick="alert(\'XSS\')">click</div>',
            '<svg onload=alert(1)>',
            '<input onfocus=alert(1) autofocus>',
        ]
        for attack in attacks:
            html = markdown_to_html(attack)
            assert 'onerror=' not in html
            assert 'onload=' not in html
            assert 'onclick=' not in html
            assert 'onfocus=' not in html
            assert '<img' not in html
            assert '<svg' not in html
            assert '<input' not in html
    
    def test_javascript_urls_blocked(self):
        """JavaScript URLs should be blocked in all forms"""
        attacks = [
            "[Click](javascript:alert('XSS'))",
            "[Click](JAVASCRIPT:alert('XSS'))",
            "[Click](JaVaScRiPt:alert('XSS'))",
            "[Click](javascript&#58;alert('XSS'))",
            "[Click](javascript&#x3A;alert('XSS'))",
            "[Click](java\nscript:alert('XSS'))",
            "[Click](java\rscript:alert('XSS'))",
            "[Click](java\tscript:alert('XSS'))",
            "[Click](java script:alert('XSS'))",
            "[Click](javascript://comment%0Aalert('XSS'))",
            "[Click]( javascript:alert('XSS'))",  # Leading space
            "[Click](javascript:alert&#40;'XSS'&#41;)",
        ]
        for attack in attacks:
            html = markdown_to_html(attack)
            # Should not contain any form of javascript: in href
            assert 'javascript:' not in html.lower()
            assert 'javascript&#' not in html.lower()
            assert 'href=' not in html or 'href=""' in html or 'Click</a>' in html
    
    def test_percent_encoded_javascript_blocked(self):
        """Percent-encoded JavaScript URLs must be blocked"""
        attacks = [
            "[Click](javascript%3Aalert%28%27XSS%27%29)",
            "[Click](%6A%61%76%61%73%63%72%69%70%74%3A%61%6C%65%72%74%28%31%29)",
            "[Click](j%61vascript:alert(1))",
            "[Click](jav%09ascript:alert(1))",  # Tab encoded
            "[Click](jav%0Aascript:alert(1))",  # Newline encoded
            "[Click](jav%0Dascript:alert(1))",  # CR encoded
        ]
        for attack in attacks:
            html = markdown_to_html(attack)
            assert 'javascript' not in html.lower()
            assert '%6A%61%76%61' not in html
            # Link should be neutralized
            assert 'href=' not in html or 'href=""' in html or 'Click</a>' in html
    
    def test_data_urls_blocked(self):
        """Data URLs with scripts should be blocked"""
        attacks = [
            "[Click](data:text/html,<script>alert('XSS')</script>)",
            "[Click](data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==)",
            "[Click](DATA:text/html,<script>alert('XSS')</script>)",
            "[Click](data&#58;text/html,<script>alert('XSS')</script>)",
            "[Click](data%3Atext/html,<script>alert('XSS')</script>)",
        ]
        for attack in attacks:
            html = markdown_to_html(attack)
            assert 'data:' not in html.lower()
            assert 'href=' not in html or 'href=""' in html or 'Click</a>' in html
    
    def test_vbscript_urls_blocked(self):
        """VBScript URLs should be blocked"""
        attacks = [
            "[Click](vbscript:alert('XSS'))",
            "[Click](VBSCRIPT:alert('XSS'))",
            "[Click](vbscript&#58;alert('XSS'))",
        ]
        for attack in attacks:
            html = markdown_to_html(attack)
            assert 'vbscript:' not in html.lower()
            assert 'href=' not in html or 'href=""' in html
    
    def test_other_dangerous_schemes_blocked(self):
        """Other dangerous URL schemes should be blocked"""
        schemes = ['file:///', 'jar:', 'chrome:', 'about:', 'res:', 'telnet:']
        for scheme in schemes:
            md = f"[Click]({scheme}example)"
            html = markdown_to_html(md)
            assert scheme not in html
    
    def test_html_entities_in_urls_decoded_and_blocked(self):
        """HTML entities in URLs should be decoded and checked"""
        attacks = [
            "[Click](&#106;&#97;&#118;&#97;&#115;&#99;&#114;&#105;&#112;&#116;&#58;alert(1))",
            "[Click](&#x6A;&#x61;&#x76;&#x61;&#x73;&#x63;&#x72;&#x69;&#x70;&#x74;&#x3A;alert(1))",
        ]
        for attack in attacks:
            html = markdown_to_html(attack)
            assert 'javascript' not in html.lower()
            assert '&#106;&#97;' not in html or '&amp;#106;&amp;#97;' in html
    
    def test_null_byte_injection(self):
        """Null bytes should be rejected"""
        with pytest.raises(ValueError, match="null bytes"):
            markdown_to_html("Test\x00javascript:alert(1)")
    
    def test_nested_encoding_blocked(self):
        """Multiple levels of encoding should be detected"""
        attacks = [
            "[Click](javascript%253Aalert(1))",  # Double encoded
            "[Click](%256A%2561%2576%2561%2573%2563%2572%2569%2570%2574%253A)",
        ]
        for attack in attacks:
            html = markdown_to_html(attack)
            assert 'javascript' not in html.lower()
            assert 'href=' not in html or 'href=""' in html


class TestURLPolicies:
    """Test different URL security policies"""
    
    def test_strict_policy_blocks_relative_urls(self):
        """STRICT policy should block relative URLs"""
        md = "[Relative](/path/to/page)"
        html = markdown_to_html(md, url_policy=URLPolicy.STRICT)
        # Should not create a link for relative URLs in strict mode
        assert 'href="/path/to/page"' not in html
        assert 'Relative' in html  # Text should still appear
    
    def test_strict_policy_blocks_protocol_relative(self):
        """STRICT policy should block protocol-relative URLs"""
        md = "[Protocol](//example.com/page)"
        html = markdown_to_html(md, url_policy=URLPolicy.STRICT)
        assert 'href="//example.com' not in html
    
    def test_allow_relative_policy(self):
        """ALLOW_RELATIVE should allow same-origin paths"""
        md = "[Relative](/safe/path)"
        html = markdown_to_html(md, url_policy=URLPolicy.ALLOW_RELATIVE)
        assert 'href="/safe/path"' in html
        assert 'rel="noopener noreferrer nofollow"' in html
    
    def test_allow_relative_blocks_protocol_relative(self):
        """ALLOW_RELATIVE should still block // URLs"""
        md = "[Protocol](//evil.com/page)"
        html = markdown_to_html(md, url_policy=URLPolicy.ALLOW_RELATIVE)
        assert 'href="//evil.com' not in html
    
    def test_relative_url_with_javascript(self):
        """Relative URLs with JavaScript should be blocked"""
        attacks = [
            "[Click](/javascript:alert(1))",
            "[Click](/path/javascript:alert(1))",
            "[Click](/../javascript:alert(1))",
        ]
        for attack in attacks:
            html = markdown_to_html(attack, url_policy=URLPolicy.ALLOW_RELATIVE)
            assert 'javascript:' not in html.lower()
    
    def test_protocol_relative_policy(self):
        """ALLOW_PROTOCOL_RELATIVE should allow // URLs to domains"""
        md = "[External](//example.com/page)"
        html = markdown_to_html(md, url_policy=URLPolicy.ALLOW_PROTOCOL_RELATIVE)
        assert 'href="//example.com/page"' in html
        assert 'rel="noopener noreferrer nofollow"' in html
    
    def test_protocol_relative_with_javascript(self):
        """Protocol-relative URLs should not allow JavaScript"""
        md = "[Click](//javascript:alert(1))"
        html = markdown_to_html(md, url_policy=URLPolicy.ALLOW_PROTOCOL_RELATIVE)
        assert 'javascript:' not in html


class TestDoSProtection:
    """Test denial-of-service protections"""
    
    def test_input_size_limit(self):
        """Large inputs should be rejected"""
        large_input = "x" * 200_000  # 200KB
        with pytest.raises(ValueError, match="exceeds maximum size"):
            markdown_to_html(large_input)
    
    def test_deep_nesting_limited(self):
        """Deep nesting should be limited"""
        # Try to create deeply nested structure
        md = "- " * 20 + "Item"
        html = markdown_to_html(md)
        # Should produce output but limit nesting
        assert 'Item' in html
        # Count actual nesting depth - should be limited
        assert html.count('<ul>') <= 10
    
    def test_long_url_rejected(self):
        """Very long URLs should be rejected"""
        long_url = "https://example.com/" + "a" * 3000
        md = f"[Link]({long_url})"
        html = markdown_to_html(md)
        assert long_url not in html
        assert 'Link' in html  # Text should appear
    
    def test_regex_dos_protection(self):
        """Regex patterns should not cause catastrophic backtracking"""
        # Patterns that could cause ReDoS in naive implementations
        patterns = [
            "*" * 1000 + "text",  # Many asterisks
            "_" * 1000 + "text",  # Many underscores
            "[" * 1000 + "text",  # Many brackets
        ]
        for pattern in patterns:
            # Should complete quickly without hanging
            html = markdown_to_html(pattern)
            assert len(html) > 0


class TestCodeBlockSecurity:
    """Test code block handling"""
    
    def test_html_in_code_blocks_escaped(self):
        """HTML in code blocks should be escaped"""
        md = "```\n<script>alert('XSS')</script>\n```"
        html = markdown_to_html(md)
        assert '&lt;script&gt;' in html
        assert '<script>' not in html
        assert '<pre><code>' in html
    
    def test_xss_in_inline_code_escaped(self):
        """Inline code should escape all HTML"""
        md = "Run `<img src=x onerror=alert(1)>` code"
        html = markdown_to_html(md)
        assert '&lt;img' in html
        assert '<img' not in html
        assert 'onerror=' not in html
    
    def test_backticks_in_code(self):
        """Code blocks handle internal backticks correctly"""
        md = "```\n`internal` backticks\n```"
        html = markdown_to_html(md)
        assert '<pre><code>`internal` backticks</code></pre>' in html


class TestEdgeCases:
    """Test edge cases and corner scenarios"""
    
    def test_empty_input(self):
        """Empty input should return empty output"""
        assert markdown_to_html("") == ""
    
    def test_non_string_input_rejected(self):
        """Non-string input should be rejected"""
        with pytest.raises(ValueError, match="must be a string"):
            converter = SecureMarkdownConverter()
            converter.convert(None)
    
    def test_mixed_attacks(self):
        """Combined attack vectors should all be neutralized"""
        md = """
# Header <script>alert(1)</script>
[JavaScript](javascript:alert(1))
[Data](data:text/html,<script>alert(1)</script>)
<img src=x onerror=alert(1)>
**Bold <script>alert(1)</script> text**
"""
        html = markdown_to_html(md)
        assert '<script>' not in html
        assert 'javascript:' not in html.lower()
        assert 'data:' not in html.lower()
        assert 'onerror=' not in html
        assert '<h1>' in html  # Valid content still works
        assert '<strong>' in html
    
    def test_unicode_handling(self):
        """Unicode should be handled correctly"""
        md = "# 你好世界 🌍\n**Émoji** 😀"
        html = markdown_to_html(md)
        assert '你好世界' in html
        assert '🌍' in html
        assert '😀' in html
    
    def test_security_attributes_always_present(self):
        """All generated links must have security attributes"""
        md = """
[Link1](https://example.com)
[Link2](http://example.org)
[Link3](mailto:test@example.com)
"""
        html = markdown_to_html(md)
        # Count links and security attributes
        link_count = html.count('<a href=')
        security_attr_count = html.count('rel="noopener noreferrer nofollow"')
        assert link_count == security_attr_count == 3
    
    def test_malformed_markdown_handled_safely(self):
        """Malformed Markdown should be handled safely"""
        malformed = [
            "[Unclosed link(https://example.com)",
            "[Link]()",  # Empty URL
            "[](https://example.com)",  # Empty text
            "**Unclosed bold",
            "*Unclosed italic",
            "```\nUnclosed code block",
        ]
        for md in malformed:
            # Should not crash or create vulnerabilities
            html = markdown_to_html(md)
            assert '<script>' not in html
            assert 'javascript:' not in html.lower()


class TestObfuscationTechniques:
    """Test advanced obfuscation techniques"""
    
    def test_hex_encoded_javascript(self):
        """Hex-encoded JavaScript should be blocked"""
        attacks = [
            "[Click](&#x6A;&#x61;&#x76;&#x61;&#x73;&#x63;&#x72;&#x69;&#x70;&#x74;&#x3A;)",
            "[Click](\\x6A\\x61\\x76\\x61\\x73\\x63\\x72\\x69\\x70\\x74:)",
        ]
        for attack in attacks:
            html = markdown_to_html(attack)
            assert 'javascript' not in html.lower()
            assert '&#x6A;' not in html or '&amp;#x6A;' in html
    
    def test_unicode_escapes_blocked(self):
        """Unicode escape sequences should be detected"""
        attacks = [
            "[Click](\\u006A\\u0061\\u0076\\u0061\\u0073\\u0063\\u0072\\u0069\\u0070\\u0074:alert(1))",
            "[Click](ja\\u0076ascript:alert(1))",
        ]
        for attack in attacks:
            html = markdown_to_html(attack)
            assert 'javascript' not in html.lower()
    
    def test_mixed_case_and_whitespace(self):
        """Mixed case and whitespace injection should be blocked"""
        attacks = [
            "[Click](JaVaScRiPt:alert(1))",
            "[Click](   javascript:alert(1))",
            "[Click](java\tscript:alert(1))",
            "[Click](java\r\nscript:alert(1))",
        ]
        for attack in attacks:
            html = markdown_to_html(attack)
            assert 'javascript' not in html.lower()
    
    def test_comment_injection(self):
        """JavaScript with comments should be blocked"""
        attacks = [
            "[Click](javascript://comment%0Aalert(1))",
            "[Click](javascript:/*comment*/alert(1))",
        ]
        for attack in attacks:
            html = markdown_to_html(attack)
            assert 'javascript' not in html.lower()


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])