# Shield

**A DLP for AI assistants. It checks text, files and pictures on my own computer, and hides passwords, tokens and keys before they reach the AI model.**

![Architecture: typed messages and tool output go through a rules engine and a small local model, pictures and PDFs are read by a local reader first, secrets are swapped for numbered placeholders, and only the masked text reaches the AI model](docs/images/how-it-works.png)

> This is a portfolio page for a personal project, not a product to install. It explains what I built and shows a part of the code. I planned, tested and measured it myself, and wrote the code with AI coding tools.

## The problem

I work with an AI assistant all day. It reads my messages, my files and what my commands print. One slip, a token in a log or a password in a screenshot, and the secret is on somebody else's server.

Blocking the whole message is not a good answer, because then people turn the tool off. Shield hides only the secret and sends the rest.

## What it looks like

This is real output of [`demo.ts`](demo.ts). The secrets in it are made up at run time.

```text
a token in a sentence
  sent:    Deploy it with <SECRET:cloudflare-api-token#1> and tell me when it is live
  masked:  Cloudflare API token

a password in Hebrew
  sent:    הסיסמה לשרת הבדיקות היא <SECRET:password#1>, תעדכן אותי
  masked:  Password

a password in a command
  sent:    curl -u admin:<SECRET:cli-flag#1> https://example.com/api
  masked:  Command-line secret

an ID that is not a secret
  sent:    Check the zone fb40d3fb789091b99bf5808d938d2d5a for errors since yesterday
  masked:  nothing

an ordinary sentence
  sent:    My password expired, how do I reset it?
  masked:  nothing
```

The assistant still understands the message, and the placeholder can be used again in a command on my computer without the assistant ever seeing the value.

<p align="center"><img src="docs/images/card.png" width="542" alt="The card Shield shows for a masked token: its type, where it was found, and the buttons Not a secret, Never this kind and Show value"></p>

<p align="center"><sub>Each mask has a card. One click releases a wrong one. The token in the picture is made up.</sub></p>

## How it finds a secret

1. **Rules.** Known token shapes, private keys, and the place a value stands in: after a password word, in a header, in a command, in a URL. In English and in Hebrew.
2. **A small model that I trained**, for what rules cannot see, such as a password that is an ordinary word. It runs on the CPU, in about 10 ms for a short message. [How I trained it](docs/model.md).
3. **A picture reader.** It reads screenshots and PDFs locally, sends the words through the same checks, and puts a black box over the secret.

What must never be hidden matters just as much: account IDs, hashes, file paths and ordinary sentences about passwords.

## What I am proud of

- **It is tested on the wire.** A test opens every request that leaves the app and looks for a made-up secret, in 46 ways a secret can get in. It runs before each new version.
- **It fails closed on a found secret.** If something breaks after a secret was found, the raw text or picture does not go out.
- **It does not log secrets.** Logs hold the type and the length, never the value.
- **It is measured.** Each change of a rule is compared with the version before it on more than 100,000 generated texts.

## What it cannot do

- It is a safety net for mistakes, not protection from somebody who wants to leak data on purpose.
- The model still marks ordinary words sometimes, and misses some passwords. The numbers are in [docs/model.md](docs/model.md).
- It runs on Windows only, inside one app.

## The code here

| Folder | What it shows |
| --- | --- |
| [`engine/`](engine) | The detection engine in TypeScript. Start with `scan.ts` and `pipeline.ts`. The tests beside the code run on the test runner of the app Shield lives in |
| [`training/`](training) | An excerpt of the training code in Python: `marker.py` is the model that marks a secret |
| [`demo.ts`](demo.ts) | The engine on five made-up texts: `npx -y tsx demo.ts` |

Not here: the interface, the local service, the trained model and its training data.

## License

All rights reserved. The code is here to be read, not reused.
