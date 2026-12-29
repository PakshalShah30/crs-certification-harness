# CRS Certification Harness

Tests an API against its OpenAPI contract, keeps the evidence, and issues a certificate if it passes.

It was built for hotel central reservation systems (CRS), and has extra checks for them: double-booked rooms, wrong currencies, one partner seeing another's guests. The rest works with any API that has an OpenAPI 3 file.

- [A failing report](reports/certification-report.html), for the bundled hotel API with nine deliberate defects
- [The same API after fixes](reports/sample-after-fixes.html), with progress over five runs
- [The certificate it earned](reports/sample-certificate.html)

Download these to see them as pages.

## Try it

You need Python 3.10 or later.

```bash
pip install git+https://github.com/PakshalShah30/crs-certification-harness
crs-harness run
```

This starts a small hotel API on your computer, tests it, and writes a report to `reports/`. It fails, as it should: 13 of 43 checks catch the nine defects. To see a pass, run `crs-harness run --defects none`.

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
- sends hostile text, and looks for crashes and leaked details
- runs your own checks

A hotel API that follows [`spec/crs-openapi.yaml`](spec/crs-openapi.yaml) gets 43 checks. Start from [`targets/partner-template.yaml`](targets/partner-template.yaml) for one of those.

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
- Hotel test bookings are cancelled at the end, and any that won't cancel are listed. For other APIs, use `clean_up` in your checks. If your API accepts an invalid value it should have refused, that record stays behind.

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
    spec["OpenAPI file"] --> run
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

- It hasn't been run against a real partner's system yet, only the bundled hotel API and a small shop API in the tests.
- The security checks are basic. They don't replace a penetration test.
- It reads OpenAPI 3.0 and 3.1, and checks JSON bodies. It doesn't handle GraphQL, SOAP or file uploads, or sign-in that needs a person.
- Separation between partners and double-booking are automatic for hotel APIs only. For others, write a check that uses `auth: other`.

## License

MIT. Made by [Pakshal Shah](https://pakshalshah.com).
