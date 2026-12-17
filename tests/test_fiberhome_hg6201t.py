import base64
import io
import tarfile
import unittest

from ontkit import fiberhome_hg6201t as fh


def _make_backup(factory_text, param_text):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, text in (("factory.conf", factory_text), ("param.xml", param_text)):
            raw = base64.b64encode(text.encode())
            info = tarfile.TarInfo(name)
            info.size = len(raw)
            tf.addfile(info, io.BytesIO(raw))
    return buf.getvalue()


class ParseBackupTests(unittest.TestCase):
    def test_parse_credentials(self):
        factory = "\n".join([
            "TelecomAccount=telecomadmin",
            "TelecomPasswd=8F1$ES$o88%s",
            "SerialNumber=38834D4FC134700C0",
            "SoftwareVersion=V1.00.M5010",
            "brmac=d4:fc:13:47:00:cc",
        ])
        param = (
            '<param name="Password" rw="2" type="s" '
            'dev_func="dev_X_CT_COM_TeleComAccount_Password" value="8F1$ES$o88%s"></param>'
            '<param name="TelnetUserName" value="root"></param>'
            '<param name="TelnetPassword" value="FH-nE7jA%5m"></param>'
            '<param name="TelnetPort" value="23"></param>'
        )
        creds = fh.parse_backup(_make_backup(factory, param))
        self.assertEqual(creds["super_user"], "telecomadmin")
        self.assertEqual(creds["super_pwd"], "8F1$ES$o88%s")
        self.assertEqual(creds["telnet_user"], "root")
        self.assertEqual(creds["telnet_pwd"], "FH-nE7jA%5m")
        self.assertEqual(creds["telnet_port"], "23")
        self.assertEqual(creds["brmac"], "d4:fc:13:47:00:cc")

    def test_password_mismatch_raises(self):
        factory = "TelecomAccount=telecomadmin\nTelecomPasswd=aaaa\n"
        param = (
            '<param name="Password" dev_func="dev_X_CT_COM_TeleComAccount_Password" value="bbbb"></param>'
            '<param name="TelnetUserName" value="root"></param>'
            '<param name="TelnetPassword" value="cccc"></param>'
        )
        with self.assertRaises(RuntimeError):
            fh.parse_backup(_make_backup(factory, param))

    def test_missing_members_raises(self):
        with self.assertRaises(RuntimeError):
            fh.parse_backup(_make_backup("TelecomAccount=telecomadmin\n", ""))


class UsbdevParseTests(unittest.TestCase):
    def test_newline_separated_candidates(self):
        info = {"imagefileupdate_usbdev": "e8_Config_Backup\nusb1_0"}
        cands = fh.usbdev_candidates(info)
        self.assertEqual(cands, ["e8_Config_Backup", "usb1_0"])
        self.assertEqual(fh.pick_usb_name(cands), "usb1_0")

    def test_single_candidate(self):
        self.assertEqual(fh.usbdev_candidates({"imagefileupdate_usbdev": "usb1_0"}), ["usb1_0"])
        self.assertEqual(fh.pick_usb_name([]), "")


if __name__ == "__main__":
    unittest.main()
