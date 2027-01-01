# A whole unlock's evidence

What `docs/unlock-by-hand.sh --save` kept of a real exchange with stage 0 on
2027-01-01, in which every check passed: the nonce it sent, the report that
came back, the host key of that SSH session, and AMD's certificate for the
processor (the same one as `../snp/`'s, at SNP level 31). It is the one
fixture that passes all of checks 1 to 9 as it stands, `host_data` included.

`unlock-key.pub` is the public half of a key made for that VM alone, which
was destroyed afterwards; `session-hostkey.pub` was made by stage 0 for that
one boot. `config` is the owner's, with a documentation address. Nothing
here is secret.

```sh
docs/unlock-by-hand.sh --verify test/fixtures/unlock test/fixtures/unlock/config
```

`provision-request` is not evidence: it is the text of a `provision` request
(`docs/unlock-exchange.md`, *A new VM*) that the tests hold vmt-unlock, the
script and stage 0 to, and `login-key.pub` is the key in it, which nobody
has the private half of.
