# Domain Checkup

[![Tests](https://github.com/A1ns2/domain-checkup/actions/workflows/tests.yml/badge.svg)](https://github.com/A1ns2/domain-checkup/actions/workflows/tests.yml)

A web app that checks the public security settings of a domain and explains the result to someone without a technical background. It gives a score, a list of fixes in order of importance, and a short summary written by a local AI model.

It only reads public DNS records and opens the home page like a visitor would. It does not scan ports or look for ways to break in.

![The report for example.com, with a score of 70 out of 100, a summary and the first fix](screenshot.png)

## What it checks

| Area | Checks | Points |
| --- | --- | --- |
| E-mail | DMARC policy, SPF record, DKIM key | 45 |
| Connection | HTTPS certificate, redirect to HTTPS | 35 |
| Browser protection | HSTS, Content-Security-Policy, framing, MIME sniffing, Referrer-Policy | 20 |

Something that cannot be checked, for example because a DNS lookup fails, does not count in the score. There is no score if less than half of the points could be checked. DKIM is never scored: a key can have any name, so not finding one proves nothing.

The points are a judgement of what matters most for a small business. There is no official standard behind them.

## Run it

You need [Docker](https://www.docker.com/) and, for the summary, [Ollama](https://ollama.com).

```
ollama pull qwen3.5:9b
docker compose up --build
```

Then open <http://localhost:8000>. Without Ollama the app still works, but there is no AI summary. On Linux without Docker Desktop, `host.docker.internal` needs extra setup before the app can reach Ollama.

| Setting | Default | Meaning |
| --- | --- | --- |
| `OLLAMA_URL` | `http://127.0.0.1:11434` | Where Ollama runs |
| `OLLAMA_MODEL` | `qwen3.5:9b` | Which model writes the summary |
| `DNS_SERVERS` | Cloudflare and Google | DNS over HTTPS servers, separated by commas |
| `ALLOWED_HOSTS` | `localhost,127.0.0.1` | Host names the app answers to |

To run the tests:

```
pip install -r requirements-dev.txt
python -m pytest
```

## How it works

```
app/domains.py    cleans up what the visitor typed, or refuses it
app/network.py    all DNS lookups and web requests
app/checks/       the checks
app/report.py     the score and the order of the fixes
app/explain.py    the AI summary
app/limits.py     saved reports and rate limits
app/main.py       the web pages
```

## Security choices

- **Server-side request forgery (SSRF).** Visitors decide which server this app connects to, so they could try to reach a router or a cloud metadata service. The app looks up the address once, refuses it if it is not public, and connects to exactly that address. Every redirect gets the same check. Only ports 80 and 443 are allowed.
- **Prompt injection.** The model never sees the domain, its DNS records or its headers. It only gets sentences written in this app, so a scanned domain cannot give it instructions.
- **AI output is not trusted.** The score and the fixes come from code. A summary is thrown out if it contains a link or a number, or if it calls the site safe.
- **Abuse.** Each visitor can start 10 new checks per minute, and at most 4 run at the same time.
- **The app itself** sends a strict Content-Security-Policy, and its container runs without administrator rights on a read-only file system.

## Limitations

- A high score does not mean that a business is secure. Passwords, software updates and people are not checked.
- Only the home page is checked, and the app does not judge how strict a Content-Security-Policy is.
- Some sites block automated visitors. Those checks then show as "Not checked", or as a site that could not be opened.
- The AI summary can be wrong. The inspection sheet is what counts.
- Rate limits and saved reports live in memory, so they only work with one server. Behind a reverse proxy, all visitors look like one unless the proxy is set up as trusted.

The [Barlow](https://github.com/jpt/barlow) font is included under the SIL Open Font License.
