# Web Shell Upload via Extension Blacklist Bypass

**Category:** File Upload Vulnerabilities
**Difficulty:** Practitioner
**Source:** PortSwigger Web Security Academy

## Summary

A file upload feature blocks dangerous extensions (`.php`, etc.) using a blacklist.
The blacklist is bypassed by abusing Apache's `.htaccess` mechanism to redefine
which file extensions the server treats as executable PHP, allowing a web shell
to be uploaded under an extension the blacklist never anticipated.

## Vulnerability Class

Insecure file upload — blacklist-based extension filtering, combined with a
server misconfiguration (per-directory config override enabled via `.htaccess`).

## Why Blacklists Fail Here

A blacklist defends against *known* bad extensions. It encodes a fixed
assumption: "if the filename doesn't end in one of these strings, it's safe."
That assumption breaks down because **what makes a file "executable" is not
an intrinsic property of its extension — it's defined by server configuration.**

On this target, Apache is running with `mod_php`, and per-directory config
overrides are enabled via `.htaccess` files. That means a file with no special
meaning by default (e.g. `.l33t`) can be made executable as PHP simply by
dropping a directive into the directory it lives in. The blacklist has no way
to anticipate an extension that doesn't exist yet.

## Exploitation Walkthrough

### 1. Recon — confirm the upload mechanism and serving path

Logged in with `wiener:peter`, uploaded a normal avatar image, and checked
Burp's HTTP history. The image is fetched via:

```
GET /files/avatars/<uploaded-filename>
```

This confirms uploaded files are served directly from a predictable,
web-accessible path — a precondition for this attack to matter at all.

### 2. Confirm the blacklist is live

Attempted to upload a file named `exploit.php` containing:

```php
<?php echo file_get_contents('/home/carlos/secret'); ?>
```

Server response rejected the upload, explicitly stating `.php` files are not
allowed. This confirms extension-based filtering is in place, and tells us the
check is almost certainly just a string match against the filename.

### 3. Identify the bypass vector — Apache `.htaccess`

Checked response headers from the upload endpoint and confirmed the backend is
Apache. Apache supports `.htaccess` files for per-directory configuration
overrides, including MIME type / handler mappings via `AddType`. Critically,
`.htaccess` is not itself an executable script extension, so it was never
considered by whoever built the blacklist.

Captured the `POST /my-account/avatar` request in Burp and sent it to Repeater.
Modified the multipart body for the file part:

- `filename` parameter changed from `exploit.php` → `.htaccess`
- `Content-Type` header for that part changed to `text/plain`
- File contents replaced with:

```
AddType application/x-httpd-php .l33t
```

This directive tells Apache: for this directory, treat any file ending in
`.l33t` as if it were PHP and run it through the PHP interpreter.

Sent the request — upload succeeded, since `.htaccess` isn't blacklisted and
isn't flagged as a script type.

### 4. Upload the actual payload under the new extension

Returned to the original PHP payload request in Repeater. Changed only the
`filename` parameter:

```
exploit.php  →  exploit.l33t
```

Sent the request. Upload succeeded — `.l33t` means nothing to the blacklist,
so there's nothing to block.

### 5. Trigger execution and exfiltrate the data

Switched to the Repeater tab holding the avatar-fetch `GET` request. Changed
the filename in the path to point at the new payload:

```
GET /files/avatars/exploit.l33t
```

Because the `.htaccess` directive is now active in that directory, Apache
executed `exploit.l33t` as PHP rather than serving it as static content. The
response body contained the contents of `/home/carlos/secret`.

### 6. Submit the secret to solve the lab.

## Root Cause

The application validates file uploads by matching the filename extension
against a blacklist. This check:

1. Only accounts for extensions the developers thought to list.
2. Has no awareness of server-level configuration mechanisms (like
   `.htaccess`) that can redefine what "executable" means for a given
   directory, independent of the application's own logic.
3. Trusts the client-supplied filename and `Content-Type` without validating
   actual file content.

The combination of (a) a filterable-but-incomplete blacklist and (b) a
webserver that honors directory-local config overrides from uploaded content
is what makes this exploitable.

## Proper Fix

- **Whitelist, don't blacklist.** Only allow a small, explicit set of safe
  extensions (e.g. `.jpg`, `.png`, `.gif`) rather than trying to enumerate
  every dangerous one.
- **Validate actual file content**, not just the filename or declared
  `Content-Type` — check magic bytes / use a proper image-parsing library to
  confirm the upload is really an image.
- **Disable `.htaccess` overrides** in the upload directory (`AllowOverride None`
  in the Apache vhost config), or better, serve uploads from a location outside
  the webroot entirely, or from a separate domain/CDN with no script execution
  capability at all.
- **Disable script execution** in the upload directory explicitly, e.g. via
  `php_admin_flag engine off` in that directory's Apache config, so even if a
  file is misidentified, it can never be executed.

## Takeaway

This generalizes beyond PHP/Apache: any environment where upload validation
happens at one layer (the application blacklist) while execution behavior can
be redefined at another layer (webserver config) is vulnerable to this class
of bypass. The same logic applies to IIS `web.config` tricks, or Node.js
servers that infer content type from extension for routing purposes.