# aws-deputy-chain

**AWS confused-deputy and cross-account trust analysis — find transitive AssumeRole trust-laundering paths to admin before an attacker does.**

**Transitive confused-deputy & trust-laundering analyzer for AWS IAM.**
Offline, pure-Python (stdlib only), no AWS credentials, no network calls.

By **Priyanshu Kumar Thakur** ([gravion-ux](https://github.com/gravion-ux)).

## The attack this catches

Single-policy scanners ask: *"does this cross-account trust have an
`sts:ExternalId`?"* Real breaches compose policies that each look fine:

```
vendor account root ──(no ExternalId)──▶ vendor-monitoring ──sts:AssumeRole──▶ deploy-admin (*:*)
any repo in the org ──(OIDC sub repo:acme/*)──▶ ci-deploy ──sts:AssumeRole──▶ deploy-admin
```

`deploy-admin`'s own trust policy only names same-account roles — a
per-policy audit calls it clean. The protection on the first hop (or its
absence) is **laundered** through role chaining. The same composition
breaks permission boundaries: a bounded dev role that can assume an
unbounded admin role is not bounded at all, because boundaries do not
travel across `AssumeRole`.

And an ExternalId that is *present* is not necessarily *effective*:
reused across vendors, predictable (`backup123`, an account id, a
dictionary word), low-entropy, or matched with `StringLike "acme-*"`
all leave the confused-deputy door open while looking compliant.

## What makes it different

Existing open-source tools in this space map external access for one
account, flag a missing ExternalId, or simulate a single IAM request.
aws-deputy-chain instead does **composition analysis over a
multi-account assume-role graph**:

| Check | Code |
|---|---|
| Cross-account trust, no ExternalId (confused deputy) | CD001 |
| `Principal: "*"` | CD002 |
| ExternalId matched with wildcard `StringLike` | CD003 |
| Weak ExternalId: short / low-entropy / dictionary / numeric / = account id / = role name | CD004 |
| ExternalId **reused** across roles or principals | CD005 |
| `*IfExists` / `Null` condition-operator bypass by omission | CD006 |
| Service principal without `aws:SourceArn`/`SourceAccount` | CD007 |
| Wildcard `aws:SourceArn` | CD008 |
| OIDC/SAML trust: missing/wildcard `:sub`, missing `:aud` | CD009 |
| Account-**root** principal (every vendor identity trusted) | CD010 |
| **Trust-laundering path** entry → … → admin/privileged role | CD011 |
| **Permission-boundary escape** via role chaining | CD012 |

Plus two things scanners usually don't give you:

- **Attack paths** — shortest exploitable chain from each external entry
  point (vendor, service, federated, wildcard) to every admin/privileged
  role, with explicit-Deny and both-sides-of-AssumeRole semantics
  (caller identity policy *and* target trust must allow the hop).
- **What-if fix ranking** — each candidate single fix is simulated
  (edge removed, graph recomputed) and ranked by how many privileged
  paths it actually eliminates, so you fix the hop that matters first.

## Usage

```bash
git clone https://github.com/gravion-ux/aws-deputy-chain
cd aws-deputy-chain
python3 -m deputy_chain analyze samples/sample_org.json
python3 -m deputy_chain analyze my-snapshot.json --json
python3 -m deputy_chain analyze my-snapshot.json --fail-on high   # CI gate, exit 2
python3 -m unittest discover -s tests -v                          # 26 tests
```

No dependencies. Python 3.10+.

## Input format

An exported snapshot (build it from `aws iam get-account-authorization-details`
output or your IaC; the tool itself never talks to AWS):

```json
{
  "accounts": [{"id": "111122223333", "name": "prod"}],
  "roles": [{
    "arn": "arn:aws:iam::111122223333:role/vendor-monitoring",
    "account": "111122223333", "name": "vendor-monitoring",
    "trust_policy": {"Version": "2012-10-17", "Statement": [
      {"Effect": "Allow",
       "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
       "Action": "sts:AssumeRole"}]},
    "identity_policies": [{"Statement": [
      {"Effect": "Allow", "Action": "sts:AssumeRole",
       "Resource": "arn:aws:iam::111122223333:role/deploy-admin"}]}],
    "permission_boundary": null
  }]
}
```

See [`samples/sample_org.json`](samples/sample_org.json) — a 3-account,
12-role org with a deliberately planted laundering chain, reused/weak
ExternalIds, a wildcard OIDC subject, an unpinned service trust, and a
boundary escape, plus one correctly-configured vendor role that must
produce no path.

## Example output (sample, trimmed)

```
aws-deputy-chain — transitive confused-deputy / trust-laundering report
accounts=3 roles=12 edges=15 exploitable_edges=13

[CRITICAL] CD001 arn:aws:iam::999988887777:root -> .../role/vendor-monitoring
           cross-account trust with no sts:ExternalId — classic confused deputy
[CRITICAL] CD011 arn:aws:iam::999988887777:root -> .../role/deploy-admin
           trust laundering: ...root -> vendor-monitoring -> deploy-admin
           reaches ADMIN role in 2 hops; per-policy checks on the final
           role alone look clean
[HIGH    ] CD005 .../role/backup-agent -> .../role/vendor-backup
           ExternalId reused across 2 roles / 2 principals
[HIGH    ] CD012 .../role/bounded-dev -> .../role/deploy-admin
           bounded-dev has a permission boundary but can assume unbounded
           deploy-admin (score 24->100); boundaries do not travel

== Attack paths to privileged roles (4) ==
- arn:aws:iam::999988887777:root  ==(2 hops)==>  deploy-admin [ADMIN]  [TRUST LAUNDERING]
- ...oidc-provider/token.actions.githubusercontent.com  ==(2 hops)==>  deploy-admin [ADMIN]
- s3.amazonaws.com  ==(1 hops)==>  lambda-processor [score=60]
- .../role/backup-agent  ==(2 hops)==>  data-reader [score=60]  [TRUST LAUNDERING]

== What-if: single fixes ranked by paths eliminated ==
- eliminates 1 path(s), 3 remain: ...root -> .../vendor-monitoring
    fix: Add sts:ExternalId (unique UUID) and trust one vendor role, not root
```

## Defensive use

Built for authorized review of your own accounts / exported snapshots.
It performs no AWS API calls and contains no exploitation code — it
reasons about policy documents you supply and tells you which single
fix breaks the most attack paths.

## Who is this for

Cloud security engineers auditing multi-account AWS trust, and pentesters mapping how a guarded vendor role can launder trust into admin access.

**Keywords:** AWS confused deputy, cross-account IAM trust, AssumeRole chains, ExternalId, IAM privilege escalation, AWS security audit, cloud security, trust laundering.

Built by Priyanshu Kumar Thakur — https://gravion-ux.github.io/portfolio/

## License

MIT — Priyanshu Kumar Thakur
