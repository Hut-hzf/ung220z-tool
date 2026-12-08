import http.cookiejar
import unittest

from ontkit.huawei import HuaweiWeb, parse_menu


FRAME = '''var ssidIdx = 0;
var menuArray =  [{name: "状态", id: "", url: "html/a.asp" , menutype: "", subMenus: [
{name: "设备信息", id: "", url: "html/b.asp" , menutype: "" }
] },
{name: "网络", id: "", url: "html/c.asp" , subMenus: [] } ];
'''


class FakeHttp:
    """按路径返回 (body, status)，未列出的路径视为 404。"""

    def __init__(self, pages):
        self.pages = pages
        self.cj = http.cookiejar.CookieJar()

    def get(self, path, raw=False):
        value = self.pages.get(path)
        if value is None:
            return "", 404
        if isinstance(value, tuple):
            return value
        return value, 200

    def post(self, path, body, raw=False):
        return self.get(path)

    def post_form(self, path, data):
        self.last_form = data
        return self.get(path)


def make(pages):
    w = HuaweiWeb("192.0.2.1")
    w.http = FakeHttp(pages)
    return w


class ParseMenuTests(unittest.TestCase):
    def test_extracts_nested_items_in_order(self):
        menu = parse_menu(FRAME)
        self.assertEqual(
            [(m["name"], m["url"]) for m in menu],
            [("状态", "html/a.asp"), ("设备信息", "html/b.asp"), ("网络", "html/c.asp")],
        )

    def test_ignores_text_without_menu(self):
        self.assertEqual(parse_menu("<html>login</html>"), [])

    def test_balanced_brackets_inside_strings(self):
        text = 'var menuArray = [{name: "a]b", url: "html/x.asp"}]; trailing'
        self.assertEqual(parse_menu(text), [{"name": "a]b", "url": "html/x.asp"}])


class DetectEntryTests(unittest.TestCase):
    PAGES = {"/": "<input id='txt_normalUsername'>", "/cu.html": "<input id='txt_Password'>"}

    def test_normal_user_uses_root(self):
        w = make(self.PAGES)
        self.assertEqual(w.detect_entry("user"), ("/", "user"))

    def test_admin_user_uses_cu_html(self):
        w = make(self.PAGES)
        self.assertEqual(w.detect_entry("CUAdmin"), ("/cu.html", "admin"))


class TokenTests(unittest.TestCase):
    TOKEN = "4f1e900aa40aff433dab6d6b88d7cad4e7aff6d8"

    def test_hex_token_is_not_stripped_to_digits(self):
        w = make({"/asp/GetRandCount.asp": "\ufeff" + self.TOKEN})
        self.assertEqual(w._token(), self.TOKEN)

    def test_login_cookies_match_page_js(self):
        w = make({})
        w._set_login_cookies()
        jar = {c.name: c.value for c in w.http.cj}
        self.assertEqual(jar["Cookie"], "body:Language:chinese:id=-1")
        self.assertEqual(jar["MenuJumpIndex"], "0")


class LoggedInTests(unittest.TestCase):
    def test_index_200_means_logged_in(self):
        w = make({"/index.asp": "<html>frame</html>"})
        self.assertTrue(w._logged_in())

    def test_does_not_probe_403_endpoints(self):
        # 只提供旧探针的 403，不应被当成已登录，也不应依赖它们。
        w = make({"/CtcApp/preindex.asp": ("Waiting...", 403),
                  "/html/ssmp/common/status.asp": ("", 403)})
        self.assertFalse(w._logged_in())

    def test_login_page_is_not_logged_in(self):
        w = make({"/index.asp": "<html>登录 <input id='txt_Password'></html>"})
        self.assertFalse(w._logged_in())


class AuditTests(unittest.TestCase):
    def test_audit_reports_menu_and_page_status(self):
        w = make({
            "/frame.asp": FRAME,
            "/index.asp": "<html>ok</html>",
            "/html/a.asp": '<input type="button"><input type="submit">',
            "/html/b.asp": ("<html>Waiting...</html>", 403),
            "/html/c.asp": "<html>no controls</html>",
        })
        info = w.audit()
        self.assertTrue(info["authenticated"])
        self.assertEqual(len(info["menu"]), 3)
        by_url = {p["url"]: p for p in info["pages"]}
        self.assertEqual(by_url["html/a.asp"]["status"], 200)
        self.assertEqual(by_url["html/a.asp"]["controls"], 2)
        self.assertEqual(by_url["html/b.asp"]["status"], 403)
        self.assertEqual(by_url["html/c.asp"]["controls"], 0)

    def test_audit_without_session_still_returns(self):
        w = make({"/frame.asp": ("", 403)})
        info = w.audit()
        self.assertFalse(info["authenticated"])
        self.assertEqual(info["menu"], [])
        self.assertEqual(info["pages"], [])


if __name__ == "__main__":
    unittest.main()
