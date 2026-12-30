import base64
import zlib
from datetime import UTC, datetime, timedelta, timezone
from html.parser import HTMLParser
from urllib.parse import parse_qs, quote, urlsplit

import pytest
from hypothesis import given
from hypothesis import strategies as st
from idp import RSA_SHA256
from lxml import etree

from fastapi_saml2_client import KeyPair
from fastapi_saml2_client.bindings import (
    FORM_HEADERS,
    parse_form,
    parse_redirect,
    post_form,
    redirect_url,
)
from fastapi_saml2_client.errors import MalformedMessageError, SignatureError
from fastapi_saml2_client.keys import sign_bytes
from fastapi_saml2_client.settings import is_safe_path
from fastapi_saml2_client.xml import (
    format_datetime,
    new_id,
    parse_datetime,
    parse_duration,
    parse_xml,
    required_attribute,
    required_text,
    text_of,
)

LIMIT = 100_000
KEY = KeyPair.generate("key", bits=2048)
URL = "https://idp.example.edu/sso"


def deflate(data: bytes) -> str:
    return quote(base64.b64encode(zlib.compress(data)[2:-4]).decode(), safe="")


class TestRedirect:
    @given(xml=st.binary(max_size=2000), relay_state=st.none() | st.text(max_size=80))
    def test_round_trip(self, xml, relay_state):
        url = redirect_url(URL, "SAMLRequest", xml, relay_state=relay_state, sign_with=KEY)
        message = parse_redirect(urlsplit(url).query.encode(), max_bytes=LIMIT)
        assert (message.kind, message.xml, message.relay_state) == (
            "SAMLRequest",
            xml,
            relay_state,
        )
        assert message.verify_detached([KEY.certificate])

    def test_unsigned(self):
        url = redirect_url(URL, "SAMLResponse", b"<x/>")
        message = parse_redirect(urlsplit(url).query.encode(), max_bytes=LIMIT)
        assert not message.verify_detached([KEY.certificate])

    def test_existing_query_is_kept(self):
        query = parse_qs(urlsplit(redirect_url(f"{URL}?a=b", "SAMLRequest", b"<x/>")).query)
        assert query.keys() == {"a", "SAMLRequest"}

    @given(data=st.data())
    def test_signature_covers_every_parameter(self, data):
        url = redirect_url(URL, "SAMLRequest", b"<x/>", relay_state="state", sign_with=KEY)
        query = urlsplit(url).query
        index = data.draw(st.integers(0, len(query) - 1))
        character = data.draw(st.sampled_from("ABCabc019&=%+"))
        tampered = query[:index] + character + query[index + 1 :]
        if tampered == query:
            return
        try:
            message = parse_redirect(tampered.encode(), max_bytes=LIMIT)
            valid = message.verify_detached([KEY.certificate])
        except (MalformedMessageError, SignatureError):
            return
        # Base64 ignores a few trailing bits, so a changed Signature may still decode the same.
        same_signature = (
            message.signature == parse_redirect(query.encode(), max_bytes=LIMIT).signature
        )
        assert not valid or (same_signature and message.xml == b"<x/>")

    def test_other_percent_encodings_verify(self):
        """Some senders use lowercase escapes. The signature is over their exact octets."""
        xml = deflate(b"<x/>").replace("%2B", "%2b").replace("%3D", "%3d")
        signed = f"SAMLRequest={xml}&SigAlg={quote(RSA_SHA256, safe='').replace('%3A', '%3a')}"
        signature = base64.b64encode(sign_bytes(KEY.private_key, RSA_SHA256, signed.encode()))
        query = f"{signed}&Signature={quote(signature.decode(), safe='')}"
        assert parse_redirect(query.encode(), max_bytes=LIMIT).verify_detached([KEY.certificate])

    @pytest.mark.parametrize(
        ("query", "error"),
        [
            ("", "exactly one of"),
            (f"SAMLRequest={deflate(b'x')}&SAMLResponse={deflate(b'x')}", "exactly one of"),
            (f"SAMLRequest={deflate(b'x')}&SAMLRequest={deflate(b'y')}", "repeats SAMLRequest"),
            (f"SAMLRequest={deflate(b'x')}&Signature=AAAA", "must appear together"),
            (f"SAMLRequest={deflate(b'x')}&SigAlg=x", "must appear together"),
            (f"SAMLRequest={deflate(b'x')}&SAMLEncoding=urn%3Ax", "SAMLEncoding"),
            ("SAMLRequest=%21", "not valid base64"),
            ("SAMLRequest=%2F%2F%2F%2F", "DEFLATE"),
            (f"SAMLRequest={deflate(b'x' * (LIMIT + 1))}", "exceeds"),
            ("SAMLRequest=\u00e9", "not ASCII"),
            ("SAMLRequest=x&other=" + "x" * 2 * LIMIT, "larger than"),
        ],
    )
    def test_malformed(self, query, error):
        with pytest.raises(MalformedMessageError, match=error):
            parse_redirect(query.encode(), max_bytes=LIMIT)

    def test_decompression_bomb_is_cut_off(self):
        bomb = deflate(b"\0" * 50_000_000)
        assert len(bomb) < 200_000
        with pytest.raises(MalformedMessageError, match="exceeds"):
            parse_redirect(f"SAMLRequest={bomb}".encode(), max_bytes=LIMIT)

    def test_weak_algorithm(self):
        sha1 = quote("http://www.w3.org/2000/09/xmldsig#rsa-sha1", safe="")
        query = f"SAMLRequest={deflate(b'x')}&SigAlg={sha1}&Signature=AAAA"
        with pytest.raises(SignatureError, match="not acceptable"):
            parse_redirect(query.encode(), max_bytes=LIMIT).verify_detached([KEY.certificate])


class FormReader(HTMLParser):
    def __init__(self, page: str) -> None:
        super().__init__()
        self.action, self.fields = None, {}
        self.feed(page)

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "form":
            self.action = values["action"]
        elif tag == "input":
            self.fields[values["name"]] = values["value"]


class TestPost:
    @given(xml=st.binary(max_size=500), relay_state=st.none() | st.text(max_size=80))
    def test_round_trip(self, xml, relay_state):
        if relay_state is not None:
            relay_state = relay_state.replace("\r", "").replace("\0", "")
        form = FormReader(post_form(URL, "SAMLRequest", xml, relay_state=relay_state))
        assert form.action == URL
        body = "&".join(f"{name}={quote(value, safe='')}" for name, value in form.fields.items())
        message = parse_form(body.encode())
        assert (message.xml, message.relay_state) == (xml, relay_state)

    def test_markup_in_values_is_escaped(self):
        page = post_form('https://x/"><script>1</script>', "SAMLRequest", b"", relay_state='"><b>')
        assert page.count("<script>") == 1
        assert "<b>" not in page

    def test_only_our_script_may_run(self):
        policy = FORM_HEADERS["Content-Security-Policy"]
        assert "'unsafe-inline'" not in policy
        assert "script-src 'sha256-" in policy

    def test_policy_allows_providers_to_embed_and_redirect(self):
        policy = FORM_HEADERS["Content-Security-Policy"]
        assert "frame-ancestors" not in policy
        assert "form-action" not in policy

    @pytest.mark.parametrize(
        ("body", "error"),
        [
            (b"", "exactly one of"),
            (b"SAMLResponse=AAAA&SAMLResponse=BBBB", "repeats a field"),
            (b"SAMLResponse=!", "not valid base64"),
            (b"SAMLResponse=\xff", "not a valid form"),
            (b"SAMLResponse=AAAA&RelayState=%ff", "not a valid form"),
            (b"&".join(b"a%d=1" % i for i in range(20)), "not a valid form"),
        ],
    )
    def test_malformed(self, body, error):
        with pytest.raises(MalformedMessageError, match=error):
            parse_form(body)

    def test_line_breaks_in_base64_are_ignored(self):
        assert parse_form(b"SAMLResponse=PHg%0D%0AvPg%3D%3D").xml == b"<x/>"


class TestXml:
    @given(st.datetimes(timezones=st.just(UTC)))
    def test_datetime_round_trip(self, value):
        assert parse_datetime(format_datetime(value)) == value.replace(microsecond=0)

    def test_datetime_is_converted_to_utc(self):
        value = datetime(2026, 1, 1, 1, tzinfo=timezone(timedelta(hours=2)))
        assert format_datetime(value) == "2025-12-31T23:00:00Z"

    @pytest.mark.parametrize(
        ("text", "microsecond"),
        [
            ("2026-01-02T03:04:05Z", 0),
            ("2026-01-02T03:04:05.1Z", 100_000),
            ("2026-01-02T03:04:05.123456789Z", 123_456),
            (" 2026-01-02T03:04:05+00:00\n", 0),
        ],
    )
    def test_datetime_forms(self, text, microsecond):
        assert parse_datetime(text) == datetime(2026, 1, 2, 3, 4, 5, microsecond, tzinfo=UTC)

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "2026-01-02",
            "2026-01-02T03:04:05",
            "2026-01-02T03:04:05+01:00",
            "2026-13-02T03:04:05Z",
            "2026-01-02T24:00:00Z",
            "\u0662026-01-02T03:04:05Z",
        ],
    )
    def test_datetime_errors(self, text):
        with pytest.raises(MalformedMessageError):
            parse_datetime(text)

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("PT1H", timedelta(hours=1)),
            ("P1DT2H3M4.5S", timedelta(days=1, hours=2, minutes=3, seconds=4)),
            ("P1Y2M", timedelta(days=425)),
            ("P999999999Y", timedelta.max),
        ],
    )
    def test_durations(self, text, expected):
        assert parse_duration(text) == expected

    @pytest.mark.parametrize("text", ["", "P", "PT", "P1DT", "1D", "-P1D", "P1S"])
    def test_duration_errors(self, text):
        with pytest.raises(MalformedMessageError):
            parse_duration(text)

    @pytest.mark.parametrize("data", [b"", b"<a>", b"text", b"<a/><b/>", b"<a>&undefined;</a>"])
    def test_not_well_formed(self, data):
        with pytest.raises(MalformedMessageError):
            parse_xml(data, max_bytes=LIMIT)

    @pytest.mark.parametrize("data", [b"<!--c--><a/>", b"<a/><!--c-->", b"<?p?><a/>", b"<a/><?p?>"])
    def test_content_outside_the_root(self, data):
        with pytest.raises(MalformedMessageError, match="comments"):
            parse_xml(data, max_bytes=LIMIT)
        assert parse_xml(data, max_bytes=LIMIT, allow_comments=True).tag == "a"

    @pytest.mark.parametrize("doctype", ['a SYSTEM "{}"', 'a [<!ENTITY % x SYSTEM "{}">%x;]'])
    def test_no_other_file_is_read(self, tmp_path, doctype):
        """CVE-2024-52806 in SimpleSAMLphp, which refused the document only after loading it."""
        broken = tmp_path / "x.dtd"
        broken.write_text("<!BROKEN")
        data = f"<!DOCTYPE {doctype.format(broken.as_uri())}><a/>".encode()
        # Reading the file would fail with another error.
        with pytest.raises(etree.XMLSyntaxError):
            etree.fromstring(data, etree.XMLParser(load_dtd=True, resolve_entities=True))
        with pytest.raises(MalformedMessageError, match="declarations are not allowed"):
            parse_xml(data, max_bytes=LIMIT)

    def test_namespaces_in_scope_are_limited(self):
        """Copying an element with n namespaces takes n squared steps."""
        many = " ".join(f'xmlns:n{i}="urn:{i}"' for i in range(101))
        with pytest.raises(MalformedMessageError, match="more than 100 namespaces"):
            parse_xml(f"<a {many}/>".encode(), max_bytes=LIMIT)
        # Many elements that declare a few each are normal, and cheap.
        siblings = '<b xmlns:x="urn:x" xmlns:y="urn:y"/>' * 500
        assert len(parse_xml(f"<a>{siblings}</a>".encode(), max_bytes=LIMIT)) == 500

    def test_namespaces_and_attributes_stay_small(self):
        """Canonicalization repeats a namespace on every element, so 120 KB can become 500 MB."""
        for name in ("a", "b"):
            data = f'<a><{name} xmlns:q="urn:{"x" * 300}"><q:y/></{name}></a>'
            with pytest.raises(MalformedMessageError, match="namespace is longer than 256"):
                parse_xml(data.encode(), max_bytes=LIMIT)
        attributes = " ".join(f'a{i}=""' for i in range(101))
        with pytest.raises(MalformedMessageError, match="more than 100 attributes"):
            parse_xml(f"<a><b {attributes}/></a>".encode(), max_bytes=LIMIT)

    def test_size_limit(self):
        assert parse_xml(b"<a/>", max_bytes=4) is not None
        with pytest.raises(MalformedMessageError, match="larger than"):
            parse_xml(b"<a/>", max_bytes=3)

    @given(st.binary(max_size=300))
    def test_garbage_only_raises_our_error(self, data):
        try:
            root = parse_xml(data, max_bytes=LIMIT)
        except MalformedMessageError:
            return
        assert isinstance(root.tag, str)

    def test_required_content(self):
        for call in (
            lambda: text_of(etree.fromstring("<a>x<b/></a>")),
            lambda: required_text(etree.fromstring("<a> </a>")),
            lambda: required_attribute(etree.fromstring('<a b=""/>'), "b"),
        ):
            with pytest.raises(MalformedMessageError):
                call()

    def test_ids_are_unique_and_valid(self):
        ids = {new_id() for _ in range(1000)}
        assert len(ids) == 1000
        for value in ids:
            etree.fromstring(f'<a xml:id="{value}"/>')


class TestSafePath:
    @pytest.mark.parametrize("path", ["/", "/a/b?c=d&e=/f#g", "/%09/x", "/\u00e9"])
    def test_accepted(self, path):
        assert is_safe_path(path)

    @pytest.mark.parametrize(
        "path",
        [
            "",
            "a",
            "https://evil.example",
            "//evil.example",
            "/\\evil.example",
            "\\\\evil.example",
            "/\t/evil.example",
            "/\n/evil.example",
            "/a b",
            "javascript:alert(1)",
            "/" + "a" * 2048,
        ],
    )
    def test_rejected(self, path):
        assert not is_safe_path(path)
