# The ideas behind sheepdog

[日本語](design-ideas.ja.md)

These are the ideas sheepdog was started with in 2026, and what became of them. It is written for people who read the
code and wonder why it is the way it is. [README.md](../README.md) tells what sheepdog does now.

## Who it is for

Most tools of this kind are made for security teams who look at a screen all day. The organizations we had in mind have
nobody like that. The person who looks after the PCs does it next to their real job, and opens the admin page when a
mail asks them to.

So the question was not "how much can we detect?" but "what can a person with
no training do with it?"

## Not a race over features

We decided early not to compete with the large commercial products feature by feature. A small team cannot win that,
and the people we make it for would not use most of it.

Instead we wanted to use what has changed: an AI can now read a long command and say in plain words what it does. That
is the work a small organization has nobody for. The agent on each PC can stay small, and the reading happens on the
server.

## What the AI may and may not do

The AI was to be in the middle of the design, so the limits came first.

- **It never stops or disconnects anything.** Its answer is advice. It can close a notice it reads as harmless, and a
  person can open that notice again.
- **It is optional.** With the AI off, or when its service is down, detection goes on as before.
- **Only the server talks to it.** The key is never on the PCs.
- **Names are replaced before anything is sent**: people, PCs, mail addresses, the organization. What cannot be
  recognized as a name is not replaced, and the page that turns the AI on says so.
- **What comes from a PC is data, not instructions.** Somebody who controls a PC can write anything into a command line,
  also a sentence meant for the AI.

## Screens for people who are not specialists

- **The conclusion comes first.** Either nothing was found, or so many things need you.
- **Everyday words.** Rule names and command lines are folded away, for the day you ask a specialist.
- **A notice answers four questions**: what happened, why it matters, what sheepdog did, and what to do now.
- **The person at the PC has one thing to remember**: if the icon turns red, tell your administrator. Our first draft had
  four icon states, a menu, five kinds of notification and two more windows. We took most of it out.
- **Say only what is true.** The PC does not say "the record was sent" while it is still waiting to be sent.
- **Say what is collected**, and what is not, on the screen itself.

The first drawings of the screens are in [mockups/](mockups/). The screens of today look different.

## A small agent, and a smaller driver

- **No outside libraries.** The agent is C and plain Win32. There is less to install, to update and to trust.
- **The driver only watches, and ends a process when it is told to.** A mistake in a driver can stop Windows, so all
  reading and deciding happens outside it.
- **A small core and a list of parts.** A new feature should be a new file, not a change to the core.
- **Signed or not at all.** Updates and detection definitions are taken only with our signature, and go to a few PCs
  before they go to all.

## Cutting a PC off must be reversible

In the first version, the driver cut off everything, the management server too. A test once did that to one of our own
PCs, and only a restart brought its network back.

From this came three rules. The way back to the management server stays open. The cut-off is done by the service, not by
the driver. And somebody with administrator rights at the PC can always undo it.

## Send as little as possible

An early plan was to collect the activity of all PCs on the server and look for what is rare. We did not do it. The
record of what a PC did stays on that PC for a few days, and when an administrator searches it, only the lines that
match are sent.

## What we chose not to make

| Not made | Why |
|---|---|
| Control of USB devices | Windows has its own management for it |
| Watching around the clock by people | It is a service by people, not software |
| Looking for old, vulnerable software | A field of its own, with good free tools |
| A screen for the Windows firewall | Windows has one |
| Protection of mail and browsers | Too wide for a small team |
| Phones | They work so differently that it would be another project |

## Ideas that are still open

These are ideas, not promises.

- **One story instead of many notices.** Join the detections that come from the same cause.
- **Definitions drafted with an AI.** An AI writes a draft, it is tried on past records, a person approves it, and it goes
  to a few PCs first. A definition written this way may only notify, never stop anything.
- **Standard output** for the log systems that larger organizations already have.
- **Reading an existing Sysmon configuration**, to make it easier to move from it.

## What we learned from

[Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) showed which events matter, and
[Sigma](https://github.com/SigmaHQ/sigma) showed that detection definitions can be shared by everybody. We also looked at
how [osquery](https://github.com/osquery/osquery), [Velociraptor](https://github.com/Velocidex/velociraptor) and
[Wazuh](https://github.com/wazuh/wazuh) solve the same problems. Being named here does not mean that they recommend
sheepdog.
