"""CWE-319: a protocol without encryption."""
import ftplib


def bad_upload(path):
    with ftplib.FTP("files.example.com") as ftp, open(path, "rb") as f:
        ftp.storbinary("STOR report.csv", f)


def good_upload(path):
    with ftplib.FTP_TLS("files.example.com") as ftp, open(path, "rb") as f:
        ftp.prot_p()
        ftp.storbinary("STOR report.csv", f)
