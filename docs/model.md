# How I trained the model

Rules find a token by its shape. They cannot find a password that looks like an ordinary word, a password typed on the wrong keyboard layout, or a value after a word they do not know. I wanted to know if a small local model can find those without hiding half of my text.

## The model

- **Base:** [mmBERT-small](https://huggingface.co/jhu-clsp/mmBERT-small), an open multilingual model with about 140 million parameters (MIT license).
- **Task:** it marks the characters of a secret, as a highlighter would. Each piece of text gets a score, and above a limit it is masked.
- **Training:** fine-tuned on my own GPU.
- **In use:** exported to ONNX, runs on the CPU, about 10 ms for a short message.

## The data

| Part | What it is |
| --- | --- |
| About 107,000 made-up texts | Sentences in Hebrew, English and a mix, some with a secret and some with a look-alike that must stay. The sentences were written with AI, and code filled in the values |
| Passwords from a public leaked list | So the model learns how people really choose passwords |
| Private texts from my own computer | Ordinary text, so the model learns what is not a secret |

**The model and the data are not published.** A part of the training text is private, and a model can remember pieces of what it was trained on.

## What the private text changed

This was the biggest lesson. The first model learned from made-up text only. It looked great in the lab and was useless in real life.

| First round, same setting | Leaked passwords found, English | Extra masks for each 1,000 real messages |
| --- | --- | --- |
| Made-up text only | 90.9% | 237.8 |
| With real ordinary text | 89.7% | 7.6 |

## The results

The second round added more passwords and more Hebrew. These numbers count only what the rules missed, in typed messages, at the setting in use.

| Test | Found |
| --- | --- |
| Made-up secrets, English | 97.4% |
| Leaked passwords, English sentence | 96.3% |
| Leaked passwords, mixed sentence | 98.6% |
| Leaked passwords, Hebrew sentence | 92.7% |

**Extra masks:** 11.3 and 3.9 for each 1,000 real messages, on two periods the model never saw. By their shape most of them are ordinary words, so I count them as wrong.

Three cases that started the work, at a stricter setting:

| Input | Rules alone | Rules and the model |
| --- | --- | --- |
| A misspelled "password" and a value on the wrong keyboard layout | 74 of 253 | 252 of 253 |
| The word "pass", a space and a value | 0 of 248 | 246 of 248 |
| A Hebrew password word and a value in Hebrew letters | 0 of 165 | 157 of 165 |

## What did not work

- **It did not pass my own bar.** Before the tests I wrote down what the model must reach, for typed messages and tool output together, with at most 3 extra masks for each 1,000 messages. No model passed.
- **I used it anyway, for typed messages first.** There a wrong mask costs one click and a miss costs a leak. It was a decision, not a pass.
- **A larger model did not help.** The base size has about twice the parameters and was not better.
- **A mistake in the test.** 12 of 506 test sentences also stood in the training text. A review found it. Without them the results move by less than one percent.
- **One training run.** I did not repeat it with another seed, so small differences mean little.
