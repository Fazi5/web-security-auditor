# Web Security Auditor

A small Python tool that checks a website's basic security settings and gives it a score out of 100. It needs Python 3.9 or newer and no other packages.

The check is passive: it opens the page the way a browser does and reads the answer. It does not attack, guess passwords or scan ports. Only audit sites you own or have permission to test.

## Run it

```bash
python auditor.py example.com
python auditor.py example.com example.org          # several sites
python auditor.py example.com --html report.html   # save a report to open in a browser
python auditor.py example.com --json               # for other programs
```

Example:

```
https://github.com/
Score: 95/100

[LOW   ] Cookie '_octo' is missing HttpOnly
         Set these flags, above all on login cookies.
[INFO  ] TLSv1.3, certificate valid for 28 more days
```

## What it checks

| Area | Checks |
|---|---|
| HTTPS | HTTPS is used, HTTP redirects to it, the certificate is trusted and not about to expire |
| Headers | HSTS, Content-Security-Policy, framing protection, `nosniff`, Referrer-Policy |
| Cookies | `Secure`, `HttpOnly` and `SameSite` flags |
| Contact | A `security.txt` file for security reports |
| Information leaks | Version numbers in the `Server` and `X-Powered-By` headers |

Each finding takes points off: high 25, medium 10, low 5, info 0. The exit code is 1 when there is a high finding, 2 when a site could not be checked, and 0 otherwise, so the tool can run in a build pipeline.

## Limits

It looks at one page of each site, and a good score does not prove a site is secure. It does not look for bugs such as SQL injection or broken access control.

## Tests

```bash
python -m unittest discover -s tests -t .
```
