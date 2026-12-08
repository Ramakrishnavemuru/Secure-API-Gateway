# Burp Suite local workflow

Burp Suite Desktop is optional. The application does not launch it or assume it is installed. Start the lab and sign in as `analyst`. In **Burp workspace**, export the approved HTTP or Repeater request blocks. Set Burp's target to `http://127.0.0.1:5001` only, use a local analyst or fixture access token where required, and send one request at a time to Repeater. Compare each weak route with the paired secure route listed in [VULNERABILITY_LAB_GUIDE.md](VULNERABILITY_LAB_GUIDE.md).

Export is restricted to fixed synthetic API paths. The import accepts supported JSON or Burp XML issue observations for localhost and approved paths. It rejects external hosts, unsupported paths, oversized content, DTD/entity declarations, malformed XML, and unexpected fields. Imported observations begin `imported_unverified`; review evidence before marking them manually verified. Notes are redacted and limited to 2000 characters. Attach only PNG, JPEG, or UTF-8 text evidence up to 256 KiB. Filenames are sanitized and files are stored in the local SQLite lab database. Do not attach secrets or personal data.

The UI can download stored attachments. Evidence and imported findings are preserved across restarts after migration. Import is a local manual workflow and does not run an active Burp scan or connect to Burp's API.
