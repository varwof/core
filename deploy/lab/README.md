# Lab tools

> **Preview / not for production.** These commands generate disposable lab
> fixtures only. Do not use them to issue production certificates or tokens.

## `aic-lab`

Archived db-gateway deployment lab fixture generator. It issues a principal
certificate, an agent AIC certificate, AIC-JWT variants, a TLS server
certificate, a rule-signing certificate and an audit code-signing certificate
from a lab sub-CA.

```sh
go run ./deploy/lab/aic-lab <sub-ca-cert.pem> <sub-ca-key.pem> <out-dir>
```

The lab AIC carries a placeholder DelegationAuthorization without a principal
signature; `DelegationAlreadyVerified` is set because DA signature verification
is not the object of these lab runs. All private keys are written under
`<out-dir>` with mode `0600`; treat the output directory as disposable test
material, never commit it or use it in production.
