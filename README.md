<div align="center">

<br>

# 🛡️ Learn TTPs

**Master the attacker's playbook. Become the defender they fear.**

<br>

[![Live Demo](https://img.shields.io/badge/▶%20Live%20Demo-0xhmza.github.io%2Flearn--ttps-534AB7?style=for-the-badge&labelColor=26215C)](https://0xhmza.github.io/learn-ttps/)

<br>

![MIT License](https://img.shields.io/badge/License-MIT-3B6D11?style=flat-square&labelColor=EAF3DE)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-854F0B?style=flat-square&labelColor=FAEEDA)
![Techniques](https://img.shields.io/badge/700%2B-Techniques-534AB7?style=flat-square&labelColor=EEEDFE)

<br>

</div>



## What is this?

The cyber threat landscape never sleeps and neither do the adversaries in it. Every day, attackers move through networks using techniques that have names, IDs, and documented patterns. **Learn TTPs** puts that entire playbook in your hands and trains you to recognize it on sight.

No accounts. No subscriptions. No fluff. Just you, your brain, and **700+ real-world attack techniques** from the MITRE ATT&CK framework.



## Why it works

Most people *read* about TTPs once and forget them by next Tuesday. That's not how expertise is built.

Learn TTPs uses **spaced repetition** — the same science-backed method used by medical students and language learners to show you each card at the exact moment before you'd forget it. A few weeks in, and technique names like `T1059.001 · PowerShell` or `T1078 · Valid Accounts` stop being trivia. They become reflexes. You start *thinking* in TTPs.

> *Knowing the attacker's language fluently means faster detections, sharper threat models, and conversations that actually move the needle.*



## Two ways to train

### 🃏 Flashcards
Flip through techniques and mitigations. The app tracks exactly what you know, what you're shaky on, and what you've nailed. Then surfaces the right card at the right moment using the **SM-2 algorithm** (same engine behind Anki).

### 🎯 Guess the Mitigation
An attack technique is shown. You pick the defenses that stop it. No hints, no hand-holding! Pure applied knowledge.



## Everything included

| Feature | Details |
|---|---|
| 🧠 SM-2 spaced repetition | The proven algorithm, adapted for ATT&CK |
| 📊 Session statistics | Watch your knowledge grow in real time |
| 💾 Persistent progress | Flashcard progress survives browser restarts |
| 🗓️ What’s new | Search techniques and mitigations added or revised in the past month |
| ✈️ 100% offline | Open `index.html` and go — no internet required |
| ⚡ Zero setup | No build step, no `npm install`, no Docker |
| 🎨 Dark cyber aesthetic | Because it slaps |



## Get started in 10 seconds

```bash
git clone https://github.com/0xhmza/Learn-TTPs.git
cd Learn-TTPs

# Open in your browser — that's it
open index.html
```

> No build step. No dependencies. Just open and study.

## ATT&CK data updates

The deck uses the Enterprise MITRE ATT&CK® STIX collection. The **What’s new** page compares published releases over a rolling calendar month. It uses MITRE’s release dates and shows additions and revisions in separate views. Technique cards use short definitions and link to the full MITRE entry. [Official STIX collection](https://github.com/mitre-attack/attack-stix-data)

Run `python scripts/update_attack_data.py` to refresh the bundled JavaScript, JSON, and CSV files locally. The generator uses Python 3.10 or newer and its standard library. Run it with `--check` to compare the current files with the upstream release without writing changes.

### GitHub Pages automation

The workflow checks for releases daily at 04:17 UTC, commits changed data to `main`, and publishes the bundled site. It also publishes site changes pushed to `main`. Use **Actions → Update ATT&CK and publish Pages → Run workflow** for a manual refresh. [Workflow](.github/workflows/update-attack.yml)

Set **Settings → Pages → Build and deployment → Source** to **GitHub Actions** to enable publishing from this workflow. [GitHub Pages publishing sources](https://docs.github.com/en/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-your-github-pages-site)


## Who it's for

- **SOC analysts** tired of Googling technique names mid-investigation
- **Red teamers** who want to speak ATT&CK fluently, not just use the wiki
- **Threat intel folks** mapping reports to framework IDs at speed
- **Blue teamers** building detections and wanting to know exactly what they're defending against
- **Cert preppers** studying for OSCP, PNPT, BTL1, or anything that touches adversary behavior



## License

Project code is [MIT licensed](LICENSE). The ATT&CK data is distributed under the [MITRE ATT&CK terms](data/LICENSE-ATTACK.txt).
