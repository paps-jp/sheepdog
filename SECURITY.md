# Security

sheepdog runs with high rights on the PCs it protects, so we want to hear about any weakness in it.

## Reporting a weakness

Please do not open a public issue. Use **Report a vulnerability** on the
[Security tab](https://github.com/paps-jp/sheepdog/security) of this repository; only the maintainers see it.
English and Japanese are both fine.

It helps to have: the part (agent, driver, server, page), the version, how to make it happen, and what
somebody could do with it. Please leave out the data of real people and organizations.

Try things only on PCs and servers of your own. Please do not test against `sheepdog.paps.jp`: real
organizations use it.

## Versions

Fixes go into the newest version. The PCs that PAPS delivers to update themselves, unless the organization
turned that off or the version is older than 1.0.2. Those have to be updated by hand. If you build sheepdog yourself, build from the newest source.

## 日本語

弱点を見つけたときは、公開の Issue ではなく、上の Security のタブの「Report a vulnerability」から知らせてください。
日本語でかまいません。`sheepdog.paps.jp` は実際に使われているので、試すときは自分のパソコンとサーバで行ってください。
