# CRS Certification Harness

**Checks that an API does what it promises, and gives you a report to prove it.**

New here? Follow the [step-by-step guide](GUIDE.md). You don't need to know how to code.

## Why it exists

Two systems, such as a hotel's booking system and a travel site, talk to each other through an API. If the API doesn't do what its documentation says, the problems show up with real customers: a room sold twice, a price in the wrong currency, one company seeing another's bookings.

Checking by hand takes hours, has to be repeated after every change, and leaves little proof. This does it with one command. You get a report of what's broken, and a certificate if nothing is. It's like a car inspection: the API is the car, its documentation is the rulebook, and the certificate is the sticker.

## Who it's for

| Who | What they get |
|---|---|
| Business and QA analysts | Requirements turned into proof, without hours of clicking |
| Integration and partner teams | A clear yes or no before going live, with the exact request that failed |
| Developers | A warning after a change, not after a complaint |
| Managers and partners | An answer to "is it ready?" that needs no technical knowledge |

If you aren't connecting to an API or releasing one, you don't need this.

## What it looks like

- [A failing report](reports/certification-report.html), for the sample hotel API with nine deliberate defects
- [The same API after fixes](reports/sample-after-fixes.html), with progress over five runs
- [The certificate it earned](reports/sample-certificate.html)

Download these to see them as pages.

## An independent project

The sample hotel system is made up, runs only on your computer and copies no company's API. Everything else follows public standards: [OpenAPI](https://www.openapis.org), OAuth 2, [GraphQL](https://graphql.org), SOAP and the [OWASP API Security Top 10](https://owasp.org/API-Security/). A test fails if an address outside a short approved list is added.

## Try it

You need Python 3.10 or later.

```bash
pip install git+https://github.com/PakshalShah30/crs-certification-harness
crs-harness run
```

This starts a small hotel API on your computer, tests it, and writes a report to `reports/`. It fails, as it should: 13 of 49 checks catch the nine defects. To see a pass, run `crs-harness run --defects none`.

## Use your own API

```bash
crs-harness init my-api
```

This makes four files to edit:

| File | What it's for |
|---|---|
| `target.yaml` | Where your API is, how to sign in, and what the harness may do |
| `checks.yaml` | Your own checks |
| `planted.yaml` | Failures to plant |
| `certificate.html` | Your certificate design |

Set `base_url` and `spec` in `target.yaml`. `spec` can be a file or an address, such as `http://localhost:8000/openapi.json`. Then:

```bash
cd my-api
crs-harness check --target target.yaml    # reads the files, tests nothing
crs-harness run --target target.yaml
```

For any API, the harness then:

- calls every endpoint it can read, and compares each answer with the contract: status, required headers, and the type and format of every field
- sends values that break the contract's own rules, and expects them to be refused
- tries every endpoint with no credentials and with made-up ones
- looks for the well-known mistakes in the OWASP API Security Top 10 (more below)
- runs your own checks

A hotel API that follows [`spec/crs-openapi.yaml`](spec/crs-openapi.yaml) gets 49 checks. Start from [`targets/partner-template.yaml`](targets/partner-template.yaml) for one of those.

### Your own checks

```yaml
checks:
  - name: A new customer can be read back
    steps:
      - send: POST /customers
        body: {name: Ada Lovelace, email: "ada-{{random}}@example.com"}
        expect: {status: 201, has: [id], missing: [password]}
        save: {customer: id}
      - send: GET /customers/{{customer}}
        expect: {status: 200, body: {name: Ada Lovelace}, under_ms: 500}
    clean_up:
      - send: DELETE /customers/{{customer}}
```

### Staying safe

- Runs start as reading only. `allow_writes` and `allow_load` are separate switches.
- It refuses to run against a target marked production, or to send credentials without https.
- Passwords and keys come from environment variables. They are hidden in reports.
- A booking whose outcome is unknown is never sent twice. Other requests are retried.
- Test records are removed at the end, where the contract has a way to delete them, and any that won't go are listed. Records your own checks make are yours to remove, with `clean_up`. For GraphQL and SOAP, records made by the built-in checks stay, so use a test system.

## Uploads, GraphQL and SOAP

The harness works out which kind of API you have from `spec`.

| Kind | `spec` | Extra checks |
|---|---|---|
| Uploads | Your OpenAPI file | Files that aren't what they claim, `../` in file names, missing, empty and oversized files |
| GraphQL | `schema.graphql`, or `introspection` to ask the API | Answers against the schema, oversized queries, changes made through a link, a schema strangers can read |
| SOAP | `service.wsdl`, or an address ending in `?wsdl` | Answers against the WSDL's schema, messages that break each rule, XML that reaches for other files |

Examples of each are in `target.yaml` and `checks.yaml`. For SOAP, list the operations that only read under `reads`; the others need `allow_writes`.

## Sign-in methods

Set one under `auth` in `target.yaml`. The file has an example of each.

| How your API signs you in | `type` | Notes |
|---|---|---|
| No sign-in | `none` | |
| API key in a header | `api_key` | Set `header` to its name |
| API key in the address, such as `?api_key=...` | `api_key` | Set `query` to its name |
| Two or more headers, such as a key and a partner ID | Any | List the others under `headers_env` |
| Username and password (Basic) | `basic` | |
| A token you already have (Bearer) | `bearer` | |
| OAuth 2, between two systems | `oauth2` | Renews itself |
| A login endpoint that returns a token or cookie | `login` | Renews itself |
| A sign-in page in the browser | `browser` | A person signs in once |
| A code entered on another device | `device` | A person signs in once |
| Signed requests (HMAC) | `signed` | You describe what gets signed |
| Amazon Web Services | `aws` | Signature Version 4 |
| A certificate that shows who you are (mutual TLS) | `certificate` | Or add `client_cert` to any other type |
| SOAP username and password | `wsse` | WS-Security, plain or digest |

**Not supported:** OAuth 1, Digest, NTLM, Kerberos, SAML, signed SOAP messages, signatures made with a private key instead of a shared secret, certificates in `.pfx` files or locked with a password, and anything that asks for a CAPTCHA or a text-message code every time.

If your API uses one of these but you can get a token or key another way, give it that with `bearer` or `api_key`. It works until the token runs out.

Not sure which you have? Look for "Authentication" in the API's documentation, or ask its developers, "How do I sign in to the test system?"

**If the sign-in doesn't work,** the run stops and says so. It writes no report, because failures caused by a wrong key say nothing about the API.

### Sign-in that needs a person

If your API's sign-in opens a web page, set `type: browser`. If it gives you a code to enter on another device, set `type: device`. Then sign in once:

```bash
crs-harness login --target target.yaml
```

Later runs renew the sign-in without you, for as long as the service allows. It's saved in your user folder, not in the project, readable only by you on Mac and Linux. `crs-harness logout` removes it. For `browser`, the service must accept `http://localhost:8765/callback` as a return address, or whatever you set as `redirect_url`.

## Security checks

| OWASP risk | What is checked |
|---|---|
| API1 Seeing someone else's records | A second account tries to read, list, change and delete the first one's records |
| API2 Weak sign-in | No credentials, made-up ones, altered, expired, unsigned and easily forged tokens, and reused signatures |
| API3 Fields you shouldn't see or set | Choosing your own ID or role, and passwords in answers |
| API4 No limits on use | Rate limits, page sizes, upload sizes and oversized queries |
| API5 Functions meant for others | Endpoints you list under `admin_only` |
| API7 Fetching private addresses | Web addresses that point inside the network |
| API8 Unsafe settings | Encryption, access from other websites, hostile text and broken requests |
| API9 Forgotten pages | Exposed settings files, and methods missing from the contract |

API6 (abusing a normal process, such as buying up stock) and API10 (trusting other companies' APIs) need someone who knows your business. Every report says what was checked and what is left for a person.

If you decide to live with a result, list it under `accepted` with a reason. It will show on the certificate as not covered.

## Plant your own failures

A check that never fails proves little. Describe a failure in `planted.yaml`:

```yaml
failures:
  - name: Prices become text
    on: GET /products
    when_status: 200
    set: {"items.*.price": "free"}
```

```bash
crs-harness run --target target.yaml --plant planted.yaml
```

Your API isn't changed. The harness alters the answer after it arrives, one failure at a time, and tells you which checks noticed. If one is missed, you have found a gap in your checks.

The bundled hotel API has nine defects of its own. Pick from them with `--defects 1,4,9`:

| # | Defect | Caught by |
|---|---|---|
| 1 | Bookings that end before they start are accepted | Booking flow |
| 2 | Updating an unknown booking returns 200, not 404 | Booking flow, contract |
| 3 | Long guest names are silently cut short | Booking flow, data |
| 4 | Simultaneous requests can both book the last room | Concurrency |
| 5 | Every booking comes back in US dollars | Data |
| 6 | Expired access tokens still work | Security |
| 7 | Rate-limited answers don't say when to try again | Security, contract |
| 8 | A quote mark in a booking number causes a crash that shows database details | Security, contract |
| 9 | Partners can see and cancel each other's bookings | Security |

## Design your own certificate

Edit `certificate.html` however you like. Words in double curly brackets, such as `{{ system }}` and `{{ date }}`, are filled in for each run, and the file lists them all. To see a change without testing again:

```bash
crs-harness certificate --template certificate.html
```

For a PDF, open the certificate in a browser and print it.

The template decides how a certificate looks, not whether it is given. There is no certificate if a check failed, if only some areas were run, or if the saved results were edited. The default design lists anything that wasn't tested, and yours can too with `not_tested`. The certificate number comes from the results, but it is not a digital signature.

## Follow progress

Every full run is saved to `history/runs.db`. Reports show the pass rate over time, what is newly broken and what was fixed.

```bash
crs-harness history
crs-harness run --target target.yaml --label "Release 2.4" --fail-on-new
```

`--fail-on-new` is for automated builds: it fails only if something that used to pass is now broken. Exit codes are 0 for a pass, 1 for a failure, 2 for a mistake in your files, and 3 if the API couldn't be reached.

## Postman

The hotel booking flow is also a [Postman collection](collection/) you can hand to a partner. If [Newman](https://www.npmjs.com/package/newman) is installed (`npm install newman`), `crs-harness run` uses it for the bundled API. Other targets use the Python version of the same checks, because Newman doesn't retry on an unreliable network.

## How it fits together

```mermaid
flowchart LR
    target["target.yaml"] --> run["crs-harness run"]
    spec["OpenAPI, GraphQL or WSDL"] --> run
    checks["checks.yaml"] --> run
    run <-->|"sign in, retry, pace"| api["Your API"]
    run --> evidence["Every request and answer"]
    evidence --> report["Report"]
    evidence --> history["History"]
    report -->|"if it passed"| certificate["Certificate"]
```

| Folder | Contents |
|---|---|
| `crs_harness/` | The harness. Each area has a file in `suites/` |
| `mock_crs/` | The bundled hotel API |
| `spec/`, `collection/` | The hotel contract and Postman collection |
| `starter/`, `templates/`, `targets/` | Files that `init` copies, and example targets |
| `tests/` | Tests of the harness itself |

To work on it: `pip install -r requirements.txt`, then `python -m pytest`. The tests check that every defect is caught on its own and that an API without defects passes.

## Limits

- It hasn't been run against a real partner's system yet, only against samples made for its tests.
- The security checks find well-known mistakes. They don't replace a penetration test, where a person tries to break in.
- Some kinds of sign-in aren't supported. They're listed under [Sign-in methods](#sign-in-methods).
- The newer sign-ins (`login`, `signed`, `aws` and `certificate`) were tested against samples only. `aws` gave the same signatures as Amazon's own library.
- Uploads aren't tested with viruses, and it can't tell whether your API scans for them.
- GraphQL subscriptions, and SOAP security beyond a username and password (such as signed messages), aren't supported.
- "One account can't see another's records" is automatic for REST. For GraphQL and SOAP, write a check that uses `auth: other`.
- It hasn't been tested on Windows.

## License

MIT. Made by [Pakshal Shah](https://pakshalshah.com).
