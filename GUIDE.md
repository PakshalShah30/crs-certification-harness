# Step-by-step guide

For anyone, with no coding needed. Allow about 20 minutes the first time.

**What you'll do:** try the tool on a sample hotel system, then point it at your own API.

## Part 1: Try it on the sample

**1. Open a terminal.** On a Mac, press Command and Space, type `Terminal`, and press Return.

**2. Check that you have Python.** Paste this and press Return:

```bash
python3 --version
```

You need 3.10 or higher. If you don't have it, install it from python.org and open a new terminal.

**3. Install the tool.** Paste these three lines:

```bash
python3 -m venv ~/crs-harness
source ~/crs-harness/bin/activate
pip install git+https://github.com/PakshalShah30/crs-certification-harness
```

If a window offers to install developer tools, accept it, wait, then paste the last line again.

**4. Run it:**

```bash
cd ~/Desktop
crs-harness run
```

It starts a pretend hotel system on your computer and tests it. After about a minute it says **FAIL**. That's correct: the sample has nine mistakes built in, so you can see them being caught.

**5. Read the report:**

```bash
open reports/certification-report.html
```

Start with **What needs fixing**. Each item says what went wrong in plain words.

**6. See a pass.** This runs the same system without the mistakes:

```bash
crs-harness run --defects none
open reports/certificate.html
```

That's the whole idea: test, fix, test again, get the certificate.

## Part 2: Test your own API

Before you start, you need:

- **A test system.** Never use the live one. It's often called staging or sandbox.
- **Permission** from whoever owns it.
- **Its description file.** Ask the developers for "the OpenAPI file", also called Swagger. For older systems it may be a "WSDL", and for GraphQL a "schema".
- **A key or login** for the test system.

**1. Make a folder of starter files:**

```bash
crs-harness init my-api
cd my-api
```

Put the description file in this folder.

**2. Open `target.yaml`** in any text editor and change these lines:

```yaml
name: My API
base_url: https://staging.example.com
spec: openapi.yaml
auth: {type: api_key, header: X-API-Key, key_env: MY_API_KEY}
```

Replace the `auth:` lines that are already there. If you sign in another way, the file has an example of each, and the README lists [what is supported](README.md#sign-in-methods).

**3. Give it your key.** Don't write it in the file. Type this instead, with your own key:

```bash
export MY_API_KEY='paste-your-key-here'
```

**4. Check for typing mistakes.** This tests nothing yet:

```bash
crs-harness check --target target.yaml
```

**5. Run it:**

```bash
crs-harness run --target target.yaml
```

It only reads from the system, so it won't change any data. The last lines say where your report is.

**6. Go further.** When the owner agrees that test records are fine, change `allow_writes: false` to `true` and run it again. Far more is tested.

## Next time

Open a terminal and paste this first:

```bash
source ~/crs-harness/bin/activate
```

## What the results mean

| Word | Meaning |
|---|---|
| **PASS** | It did what the description promises |
| **FAIL** | It didn't. The report shows the request, so a developer can repeat it |
| **skip** | Not tested, with the reason beside it. Often a missing example |

## If something goes wrong

| You see | Do this |
|---|---|
| `command not found: crs-harness` | Paste the line under **Next time** |
| `environment variable ... is not set` | Do step 3 of Part 2 again. It's forgotten when you close the terminal |
| `Couldn't reach it` | Check `base_url`, and whether you need your company's VPN |
| `Couldn't sign in` | The key is wrong or has expired, or it's another kind of sign-in. The API itself wasn't tested |
| `add a valid body under examples` | Ask a developer for a sample request, and add it in `target.yaml` |

## Words you'll meet

- **API:** how one system asks another for something
- **Contract:** the description of what the API promises
- **Endpoint:** one thing the API can do, such as "make a booking"
- **Staging:** a practice copy of the real system
