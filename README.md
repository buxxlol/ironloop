# Ironloop

Ironloop finds the ways into your own Windows PC, Linux server or Discord bot, helps you close them, and then checks that they are closed. It is for students, gamers, bot developers and small server owners, not security experts.

![Practice mode on a made-up PC: Ironloop finds the old SMB1 file sharing, turns it off, tries the same way in again, and then undoes the change](docs/demo.gif)

## Try it in a minute

You need [Python](https://www.python.org/downloads/) 3.10 or later. There is nothing else to install. On Linux, type `python3` instead of `python`.

```
git clone https://github.com/buxxlol/ironloop
cd ironloop
python -m ironloop practice
```

Practice mode opens a dashboard in your browser with three made-up machines full of holes. Fixing them changes nothing on your computer, so press everything.

Prefer a shorter command? `pip install .` lets you type `ironloop` instead of `python -m ironloop`. (Recent Debian and Ubuntu only allow that inside a [virtual environment](https://docs.python.org/3/library/venv.html).)

### Check your Windows PC

```
python -m ironloop dashboard
```

Scanning only reads. Nothing is changed until you choose a fix. Windows only allows fixes from an administrator window: right-click Terminal and choose **Run as administrator**. Do not leave the dashboard open as administrator when you have finished.

If outdated apps are listed as "not checked", run `winget upgrade` yourself once. Windows may want you to accept its terms, and Ironloop never does that for you.

Prefer the terminal? `scan` checks once and prints what it found:

```
python -m ironloop scan
python -m ironloop scan --folder "C:\path\to\folder"
```

`--folder` also looks through that folder's files for passwords and tokens you left behind. It shows where they are, never what they are.

### Check a VPS or Linux server

The dashboard only ever listens on the machine it runs on, so you reach it through an SSH tunnel. On your own computer, connect like this:

```
ssh -L 8737:127.0.0.1:8737 you@your-server
```

Then, in that same window, on the server:

```
git clone https://github.com/buxxlol/ironloop
cd ironloop
sudo python3 -m ironloop dashboard
```

Open the link it prints in your own browser. Without `sudo`, the firewall and SSH checks are listed as "not checked", and fixes are refused.

On a real server, SSH and firewall weaknesses come with steps and no fix button, because a mistake there can lock you out. Adding `--server-fixes` offers the automatic fixes too. **They have not been tried on a real server yet**, so read [Limits](#limits) first.

### Check a Discord bot

```
python -m ironloop dashboard --only-bot --bot "C:\path\to\my-bot"
```

Leave out `--only-bot` to check the computer as well. Repeat `--bot` for more bots. This reads the bot's files. It never runs the bot or connects to Discord.

### Fix and undo from the terminal

A scan prints an ID for each weakness it can fix. Use it with the same options as the scan:

```
python -m ironloop fix "bot.env_ignored:.env" --only-bot --bot "C:\path\to\my-bot"
python -m ironloop undo THE-ID-IT-PRINTED --only-bot --bot "C:\path\to\my-bot"
```

`fix` tells you what will change and waits for you to type `yes`.

## How it works

Three agents take turns:

- **Breach** checks each way in.
- **Rogue** joins the weaknesses into routes an attacker could take, and says which it would try next.
- **Sentry** makes the fixes you approve, and undoes them if you change your mind.

```mermaid
flowchart LR
    A[Breach checks] --> B[Rogue plans a route]
    B --> C{You approve a fix?}
    C -- yes --> D[Sentry fixes]
    D --> E{Breach: still there?}
    E -- no --> A
    E -- yes --> F[Sentry undoes it]
    F --> A
```

Breach reads settings and files. It does not run real attacks. "Closed" means the same check no longer finds the weakness.

Every fix is written to an undo list before it is made. If the weakness is still there afterwards, the change is undone automatically, so you are not left with a change that did nothing.

**Watch mode**, switched on in the dashboard, scans again about every 10 minutes and reports anything new. It never fixes anything by itself, and it stops when you close Ironloop.

## What it checks

"Fix" means Ironloop can make the change after you approve it. "Steps" means it tells you what to do.

### Windows PCs

| Check | Fix or steps |
|---|---|
| Programs that accept connections from your network | Fix: a firewall rule blocks the port |
| Firewall off | Fix |
| Old file sharing (SMB1) on | Fix |
| Remote Desktop on | Fix |
| Guest account on | Fix |
| Folder shared with everyone | Fix |
| Service path without quotes | Fix |
| Service program that anyone can replace | Steps |
| No antivirus running | Steps |
| Admin prompts (UAC) off or set to never notify | Steps |
| Windows password stored for automatic sign-in | Steps |
| Program that starts from a temporary or Downloads folder | Steps |
| No Windows update installed for more than 45 days | Steps |
| Apps out of date | Steps |
| Passwords and tokens in files (only with `--folder`) | Steps |

### Linux servers

| Check | Fix or steps |
|---|---|
| Private service, such as a database, open to the internet | Steps, or a fix with `--server-fixes` |
| No firewall running | Steps, or a fix with `--server-fixes` |
| Root can sign in over SSH with a password | Steps, or a fix with `--server-fixes` |
| SSH accepts passwords | Steps, or a fix with `--server-fixes` |
| SSH accepts empty passwords | Steps, or a fix with `--server-fixes` |
| Docker open to every user | Fix |
| Scheduled task or service file that anyone can edit | Fix |
| Second account with root's powers | Steps |
| User with full control and no password | Steps |
| App running as root | Steps |
| Security updates waiting, automatic updates off, apps out of date (Debian and Ubuntu only) | Steps |
| Passwords and tokens in files (only with `--folder`) | Steps |

Even with `--server-fixes`, an SSH fix is only offered while you are signed in with an SSH key that still works, and a firewall fix only when Ironloop can tell which port keeps you connected. Otherwise you get the steps.

### Discord bots

| Check | Fix or steps |
|---|---|
| Secrets file not ignored by Git | Fix for `.env`: adds it to `.gitignore`. Steps for other names |
| Secrets file saved in Git, now or in its history | Steps |
| Token written in the code | Steps |
| Bot asks for Administrator | Steps |
| Bot can run code or system commands | Steps |
| Package versions not fixed | Steps |

Anything Ironloop could not read is listed as "not checked". It is never counted as fine.

## How the prediction works

Some weaknesses only matter together. Each check says what an attacker needs first and what they gain, so Rogue can chain them: an outdated app lets someone run a program, and a badly protected service then gives that program full control.

Each step has an ease from 0 to 1, based on how serious the weakness is. The score multiplies the steps together, then by how bad the result would be, and shows it out of 100. In practice mode, the outdated WinRAR (0.93) followed by the replaceable service (0.9), ending in full control (1.0), scores 84.

**The score is an order, not a probability.** The ease numbers were picked by hand to sort routes sensibly. A score of 84 does not mean an 84% chance of being hacked. It means "look at this before the one that scores 60".

Two public lists help rank outdated apps:

- **[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities)** is a US government list of flaws with reliable evidence that attackers have used them. Ironloop gives an outdated app its own warning if any flaw in that app is on the list. The warning is high if CISA listed a flaw in the last 60 days and medium if they are all older, because you probably have the fix for an old one. Neither list says which versions are affected, so Ironloop cannot tell you for certain.
- **[EPSS](https://www.first.org/epss/)**, published by FIRST, estimates the probability that a flaw will be exploited somewhere in the wild in the next 30 days. It is about the flaw, not about you: it does not know whether you are exposed or how much damage would follow ([FIRST's FAQ](https://www.first.org/epss/faq)). Ironloop takes the highest EPSS figure among the app's five newest KEV flaws, and uses it as the ease of that step if a flaw was listed in the last 60 days and the figure is higher than the usual number.

## The AI is optional, and cannot change anything

Everything above works without AI. If [Ollama](https://ollama.com/download) is running on your computer, a local model also suggests which route to worry about and what to fix first.

**What it is sent:** the type of machine, and for each weakness a fixed title, a severity and a fixed explanation, plus the routes and their scores. A title can include a port number, a count or the name of a well-known app. File names, paths, account names and file contents are left out, so text planted in a file on your machine has no way to reach it.

**What it can answer:** the label of one route, the labels of up to three weaknesses, and two short pieces of text. Labels that were not in the question are thrown away. The text is shown as plain text and can be wrong.

**What it can change:** nothing. Its answer never starts a fix. Every change comes from a fixed list in [`actions.py`](ironloop/actions.py), which checks its values and needs your approval.

To set it up, install Ollama, then download a small model:

```
ollama pull qwen3.5:4b
```

Ironloop uses the smallest model you have. Pick another with `--model NAME`, or turn the AI off with `--no-ai`. The first answer can take a few minutes while the model loads.

Ollama also offers cloud models, which run on its servers. Ironloop never uses those, so the list of your weaknesses stays on your computer.

## Privacy

There is no account, no tracking and no Ironloop server. This is everything that uses the network:

| What | When | What the other side learns |
|---|---|---|
| Downloads the KEV list from `cisa.gov` and the EPSS list from `epss.empiricalsecurity.com` | When you start anything except practice mode, if the saved copy is more than a day old | Your IP address, as with any download. Both lists are downloaded whole and searched on your computer, so neither site learns which apps you have |
| Runs `winget upgrade` to find outdated apps | Every scan of a Windows PC, including in watch mode | `winget` contacts its own sources, run by Microsoft. What it sends is up to `winget` |
| Asks Ollama, at `127.0.0.1` | After a scan, if Ollama has a model | Nothing: it stays on your computer. Ollama's cloud models are never used |

On Linux, `apt list --upgradable` reads the package lists already on the server and does not go online. Run `sudo apt update` first, or the answer may be old.

Ironloop keeps two files in `.ironloop` in your home folder. With `sudo`, that is usually `/root/.ironloop`.

- `exploits.json`: the two public lists.
- `journal.json`: the fixes you made and how to undo them. It can include names from your machine, such as a shared folder, a service or the path of your bot. It never includes the passwords or tokens Ironloop finds.

Delete the folder to remove both, but you then lose the undo list. Practice mode saves nothing.

The dashboard's link contains a random key that changes each time you start it. Keep it private: anyone using that computer who has the link can approve fixes.

## Limits

- **It cannot block every possible threat.** It looks for the weaknesses in the tables above and nothing else.
- **A clean report does not mean you are safe.** It means these checks found nothing. Read the "not checked" list too.
- **It does not replace antivirus, updates or backups.** It is not an antivirus and does not look for malware.
- **It is new, and parts have had little real use:**
  - The Windows checks have been run on a real Windows 11 PC.
  - The Linux checks have been run on the Ubuntu machines GitHub uses for testing and against saved command output, not on a server in daily use.
  - The fixes that change Windows or Linux settings have only been tested on practice machines and with the system commands replaced by stand-ins. They have not been tested on a real machine.
- **You can lock yourself out of a server.** That is why its SSH and firewall fixes are off unless you add `--server-fixes`. Before you use one, make sure your hosting company gives you a web console, keep your current connection open, and test a second connection before you close the first. Ironloop does not undo a change by itself if you lose the connection.
- **Open ports are worked out from your firewall's rules.** Nothing tries to connect from another device, and only TCP is checked.
- **Token search is a pattern match.** It knows a few common kinds of token, misses others, and can flag things that are not real tokens.

Only use Ironloop on machines you own or have permission to check.

## Add your own check

A check has three parts: something that **collects** a fact, some fixed **text**, and a rule that turns the fact into a **finding**. Here is a whole one. It finds bots that turn off the check that they are really talking to the right website.

**1. Collect the fact.** All four edits are in `ironloop/bots.py`. Add the pattern above `class BotHost`:

```python
NO_TLS = re.compile(r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false")
```

In `_read`, add an empty list to the `seen` dictionary:

```python
                "no_tls": [],
```

At the end of the `for` loop in `_read`, inside `if is_code:`, fill it:

```python
                seen["no_tls"] += [{"path": name, "line": number}
                                   for number, line in enumerate(text.split("\n"), 1)
                                   if NO_TLS.search(line)]
```

In `collect`, pass it on, just before `return facts` at the end:

```python
        facts["no_tls"] = seen["no_tls"]
```

If the files cannot be read, the fact is missing and the report shows it as "not checked".

**2. Write the text.** In `ironloop/checks.py`, add this to `CATALOGUE`:

```python
    "bot.no_tls": Check(
        "Encryption checks turned off", "Someone on the same network could read or change what the "
        "bot sends.", "Remove verify=False (Python) or rejectUnauthorized: false (JavaScript).",
        "outside", "accounts", "Listen in on the bot's traffic"),
```

The last line is for Rogue: what an attacker needs first, what they gain, and what the step is called.

**3. Turn the fact into a finding.** At the end of `check` in `ironloop/bots.py`:

```python
    for item in facts.get("no_tls", "Encryption checks", []):
        add(Finding("bot.no_tls", f"{item['path']}:{item['line']}", 2,
                    "The bot does not check who it is talking to", where(item)))
```

The `2` is the severity, from 1 (low) to 4 (critical). Keep names and paths out of the title: titles are sent to the AI. Put them in the detail, which here is `where(item)`.

**4. Put the hole in the practice bot.** In `ironloop/practice.py`, add this to `BOT`:

```python
    "no_tls": [{"path": "api.js", "line": 3}],
```

**5. Test it.** Save this as `tests/test_no_tls.py`:

```python
import tempfile
import unittest
from pathlib import Path

from ironloop import checks
from ironloop.bots import BotHost


class NoTls(unittest.TestCase):
    def scan(self, code):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "bot.py").write_text(code)
            report = checks.run("bot", BotHost(folder).collect())
        return [finding.check for finding in report.findings]

    def test_found(self):
        self.assertIn("bot.no_tls", self.scan("requests.get(url, verify=False)"))

    def test_not_found(self):
        self.assertNotIn("bot.no_tls", self.scan("requests.get(url, verify=True)"))
```

```
python -m unittest tests.test_no_tls
```

Run `python -m ironloop practice` and your check is on the practice bot.

This check has no fix, so people get the steps you wrote. A fix also needs an entry in `ACTIONS` in `ironloop/actions.py`, with a way to undo it. Copy `bot.gitignore`, the simplest one, and test it on the practice bot first.

## Run the tests

```
python -m unittest discover -s tests
```

The tests change nothing on your computer.

## Licence

[MIT](LICENSE), copyright the Ironloop contributors.
