"""Transitive confused-deputy / trust-laundering analysis for AWS IAM.

Offline, stdlib-only. Input is an exported snapshot (see README schema);
no AWS credentials, no network, no live target is ever contacted.

Why this exists: single-policy scanners flag a cross-account trust that is
missing sts:ExternalId. They miss the composition failures:
  * a *well-guarded* vendor role that can sts:AssumeRole an admin role
    (the ExternalId protection is "laundered" away in one hop),
  * an ExternalId that is present but reused, predictable, low-entropy,
    or matched with StringLike wildcards (present != effective),
  * condition operators (*IfExists, Null) that silently pass when the
    key is absent,
  * a permission boundary that does not travel when its role assumes an
    unbounded role,
  * service-principal trusts with wildcard / missing aws:SourceArn.
This module builds the multi-account assume-role graph, finds entry ->
privileged paths, scores every edge, and ranks single fixes by how many
privileged paths they actually eliminate (what-if simulation).
"""
from __future__ import annotations

import fnmatch
import math
import re
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

SENSITIVE_ACTIONS = {
    "iam:createpolicyversion", "iam:setdefaultpolicyversion",
    "iam:attachrolepolicy", "iam:attachuserpolicy", "iam:putrolepolicy",
    "iam:putuserpolicy", "iam:createaccesskey", "iam:updateloginprofile",
    "iam:updateassumerolepolicy", "iam:passrole", "sts:assumerole",
    "lambda:createfunction", "lambda:updatefunctioncode",
    "ec2:runinstances", "secretsmanager:getsecretvalue",
    "kms:decrypt", "s3:getobject", "dynamodb:scan",
}

_DICT_WORDS = {"vendor", "external", "customer", "prod", "production",
               "test", "admin", "default", "changeme", "secret", "aws",
               "monitoring", "backup", "support", "integration"}


def _as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _statements(policy):
    if not policy:
        return []
    return [s for s in _as_list(policy.get("Statement", [])) if isinstance(s, dict)]


def account_of_arn(arn: str):
    m = re.match(r"arn:aws[a-z-]*:[^:]*:[^:]*:(\d{12}):", arn or "")
    return m.group(1) if m else None


def shannon_entropy(s: str) -> float:
    """Bits per character."""
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def external_id_quality(value: str, *, role_account="", principal_account="",
                        role_name="") -> list[str]:
    """Return weakness reasons for one ExternalId value ([] = strong)."""
    reasons = []
    v = str(value)
    if "*" in v or "?" in v:
        reasons.append("wildcard in ExternalId value")
    if len(v) < 16:
        reasons.append(f"short ({len(v)} chars, want >=16 / UUID)")
    if shannon_entropy(v) * max(len(v), 1) < 64 and len(v) >= 4:
        # total entropy estimate; UUIDv4 ~= 122 bits
        if not re.fullmatch(r"[0-9a-fA-F-]{36}", v):
            reasons.append("low total entropy (<64 bits estimated)")
    low = v.lower()
    if v in (role_account, principal_account) and v:
        reasons.append("equals an AWS account id (public, guessable)")
    if role_name and low == role_name.lower():
        reasons.append("equals the role name")
    if any(w in low for w in _DICT_WORDS) and len(v) < 24:
        reasons.append("contains a dictionary/vendor word")
    if re.fullmatch(r"\d+", v):
        reasons.append("purely numeric (enumerable)")
    if re.search(r"(.)\1{3,}", v):
        reasons.append("repeated-character run")
    if re.fullmatch(r"(0123456789|1234567890|abcdef|qwerty).*", low):
        reasons.append("sequential pattern")
    return reasons


@dataclass
class Edge:
    source: str            # principal id / role arn / service / federated
    target: str            # role arn assumed
    kind: str              # cross-account|same-account|service|federated|wildcard|identity-policy
    external_ids: list = field(default_factory=list)
    conditions: dict = field(default_factory=dict)   # operator -> {key: [vals]}
    weaknesses: list = field(default_factory=list)   # (code, severity, msg)
    blocked_by_deny: bool = False

    @property
    def exploitable(self) -> bool:
        """An attacker-controlled entry can plausibly traverse this edge
        without knowing a strong secret. Same-account identity edges are
        traversable once you hold the source role."""
        if self.blocked_by_deny:
            return False
        if self.kind in ("wildcard", "identity-policy", "same-account"):
            return True
        codes = {c for c, _, _ in self.weaknesses}
        # Strong ExternalId / pinned OIDC sub / pinned SourceArn stop us.
        return bool(codes & {"CD001", "CD002", "CD003", "CD004", "CD006",
                             "CD007", "CD008", "CD009", "CD010"})

    @property
    def max_severity(self) -> str:
        if not self.weaknesses:
            return "info"
        return max((s for _, s, _ in self.weaknesses),
                   key=lambda s: SEVERITY_ORDER[s])


@dataclass
class Role:
    arn: str
    account: str
    name: str
    trust_policy: dict = field(default_factory=dict)
    identity_policies: list = field(default_factory=list)
    permission_boundary: dict | None = None

    def allowed_actions(self):
        """(action_pattern, resource_pattern) Allow pairs, minus nothing.
        Explicit Deny handled in is_admin/sensitive checks separately."""
        out = []
        for pol in self.identity_policies:
            for st in _statements(pol):
                if str(st.get("Effect", "")).lower() != "allow":
                    continue
                for a in _as_list(st.get("Action")):
                    for r in _as_list(st.get("Resource", "*")):
                        out.append((str(a).lower(), str(r)))
        return out

    def denied(self, action: str, resource: str = "*") -> bool:
        for pol in self.identity_policies:
            for st in _statements(pol):
                if str(st.get("Effect", "")).lower() != "deny":
                    continue
                if any(fnmatch.fnmatch(action.lower(), str(a).lower())
                       for a in _as_list(st.get("Action"))) and \
                   any(fnmatch.fnmatch(resource, str(r))
                       for r in _as_list(st.get("Resource", "*"))):
                    return True
        return False

    def boundary_allows(self, action: str) -> bool:
        if not self.permission_boundary:
            return True
        for st in _statements(self.permission_boundary):
            if str(st.get("Effect", "")).lower() == "allow" and \
               any(fnmatch.fnmatch(action.lower(), str(a).lower())
                   for a in _as_list(st.get("Action"))):
                return True
        return False

    @property
    def is_admin(self) -> bool:
        for a, r in self.allowed_actions():
            if a in ("*", "*:*") and r == "*" and not self.denied("iam:CreateUser"):
                return True
        return False

    def sensitive_actions(self):
        hits = set()
        for a, r in self.allowed_actions():
            for s in SENSITIVE_ACTIONS:
                if fnmatch.fnmatch(s, a) and not self.denied(s):
                    hits.add(s)
        return sorted(hits)

    @property
    def privilege_score(self) -> int:
        if self.is_admin:
            return 100
        score = min(90, 12 * len(self.sensitive_actions()))
        acts = {a for a, _ in self.allowed_actions()}
        if any(a.endswith(":*") for a in acts):
            score += 15
        return min(score, 95)


def _condition_map(stmt):
    cond = stmt.get("Condition") or {}
    out = {}
    for op, kv in cond.items():
        if isinstance(kv, dict):
            out[op] = {str(k).lower(): [str(x) for x in _as_list(v)]
                       for k, v in kv.items()}
    return out


def _cond_values(conds, key):
    """[(operator, value)] for a condition key, any operator."""
    return [(op, v) for op, kv in conds.items()
            for v in kv.get(key.lower(), [])]


class DeputyChain:
    def __init__(self, snapshot: dict):
        self.accounts = {str(a["id"]): a for a in snapshot.get("accounts", [])}
        self.roles: dict[str, Role] = {}
        for r in snapshot.get("roles", []):
            arn = r["arn"]
            self.roles[arn] = Role(
                arn=arn,
                account=str(r.get("account") or account_of_arn(arn) or ""),
                name=r.get("name") or arn.rsplit("/", 1)[-1],
                trust_policy=r.get("trust_policy") or {},
                identity_policies=r.get("identity_policies") or [],
                permission_boundary=r.get("permission_boundary"),
            )
        self.edges: list[Edge] = []
        self.findings: list[dict] = []
        self._build_edges()
        # dedupe parallel hops (trust edge + identity edge model one hop);
        # keep the edge carrying more weakness evidence
        best = {}
        for e in self.edges:
            k = (e.source, e.target)
            if k not in best or len(e.weaknesses) > len(best[k].weaknesses):
                best[k] = e
        self.edges = list(best.values())
        self._external_id_reuse()
        self._paths_cache = None

    # ---------- graph construction ----------
    def _deny_blocks(self, role: Role, principal: str) -> bool:
        for st in _statements(role.trust_policy):
            if str(st.get("Effect", "")).lower() != "deny":
                continue
            for _hint, p in self._principals(st):
                if p == principal or p == "*":
                    return True
        return False

    def _trust_allows(self, target: "Role", source_arn: str) -> bool:
        src_acct = account_of_arn(source_arn)
        for st in _statements(target.trust_policy):
            if str(st.get("Effect", "Allow")).lower() != "allow":
                continue
            for _hint, princ in self._principals(st):
                if princ in ("*", source_arn):
                    return True
                if src_acct and princ in (src_acct,
                                          f"arn:aws:iam::{src_acct}:root"):
                    return True
        return False

    @staticmethod
    def _principals(stmt):
        """Yield (kind_hint, principal_string)."""
        princ = stmt.get("Principal")
        if princ == "*":
            yield "wildcard", "*"
            return
        if isinstance(princ, dict):
            for key, vals in princ.items():
                for v in _as_list(vals):
                    yield key, str(v)

    def _build_edges(self):
        for role in self.roles.values():
            for st in _statements(role.trust_policy):
                if str(st.get("Effect", "Allow")).lower() != "allow":
                    continue
                actions = [str(a).lower() for a in _as_list(st.get("Action"))]
                if actions and not any(fnmatch.fnmatch("sts:assumerole", a) or
                                       fnmatch.fnmatch("sts:assumerolewithwebidentity", a) or
                                       fnmatch.fnmatch("sts:assumerolewithsaml", a)
                                       for a in actions):
                    continue
                conds = _condition_map(st)
                for hint, princ in self._principals(st):
                    self.edges.append(self._trust_edge(role, hint, princ, conds))
            # identity-policy AssumeRole edges (role -> role chaining)
            for a, res in role.allowed_actions():
                if not fnmatch.fnmatch("sts:assumerole", a):
                    continue
                for target in self.roles.values():
                    if target.arn == role.arn:
                        continue
                    if not (fnmatch.fnmatch(target.arn, res) or res == "*"):
                        continue
                    # AssumeRole needs BOTH sides: caller identity policy
                    # AND the target trust policy naming the caller (or its
                    # account root / '*'). Identity '*' alone opens nothing.
                    if not self._trust_allows(target, role.arn):
                        continue
                    if any(e.source == role.arn and e.target == target.arn
                           for e in self.edges):
                        continue  # trust edge already models this hop
                    if not role.denied("sts:AssumeRole", target.arn):
                        self.edges.append(Edge(
                            source=role.arn, target=target.arn,
                            kind="identity-policy"))

    def _trust_edge(self, role, hint, princ, conds) -> Edge:
        weak = []
        ext = _cond_values(conds, "sts:externalid")
        ext_ids = [v for _, v in ext]
        # condition-operator bypasses apply to every guarded key
        for op, kv in conds.items():
            if op.lower().endswith("ifexists"):
                weak.append(("CD006", "high",
                             f"{op} passes when the key is absent — "
                             f"guard on {sorted(kv)} is bypassable by omission"))
            if op.lower() == "null":
                weak.append(("CD006", "high",
                             "Null condition on a trust guard — verify polarity; "
                             "Null:true passes precisely when the key is missing"))

        if hint == "wildcard" or princ == "*":
            weak.append(("CD002", "critical",
                         "Principal '*' — any AWS identity worldwide can assume"))
            kind = "wildcard"
        elif hint.lower() == "service":
            kind = "service"
            src_arn = _cond_values(conds, "aws:sourcearn")
            src_acct = _cond_values(conds, "aws:sourceaccount")
            if not src_arn and not src_acct:
                weak.append(("CD007", "high",
                             f"service principal {princ} with no aws:SourceArn/"
                             "SourceAccount — any customer's resource can "
                             "trigger this role (service confused deputy)"))
            elif src_acct and not src_arn:
                weak.append(("CD007", "medium",
                             "aws:SourceAccount without aws:SourceArn — every "
                             "resource in that account is trusted, not one resource"))
            for _, v in src_arn:
                if "*" in v:
                    weak.append(("CD008", "high",
                                 f"aws:SourceArn wildcard '{v}' trusts a class "
                                 "of resources, not a specific one"))
        elif hint.lower() == "federated":
            kind = "federated"
            subs = [(op, v) for op, kv in conds.items()
                    for k, vs in kv.items() if k.endswith(":sub") for v in vs]
            auds = [(op, v) for op, kv in conds.items()
                    for k, vs in kv.items() if k.endswith(":aud") for v in vs]
            if not subs:
                weak.append(("CD009", "critical",
                             f"OIDC/SAML federated trust {princ} with no :sub "
                             "condition — any identity from that provider"))
            for _, v in subs:
                if v.endswith(":*") or v == "*" or ":repo:*" in v or \
                   re.search(r"repo:[^/]+/\*", v) or v.count("*") and \
                   not re.search(r"repo:[^:]+/[^:*]+:", v):
                    weak.append(("CD009", "high",
                                 f"OIDC :sub '{v}' is wildcard-scoped "
                                 "(org/repo-wide, not one repo+ref)"))
            if not auds:
                weak.append(("CD009", "medium",
                             "federated trust with no :aud condition"))
        else:  # AWS principal
            p_acct = princ if re.fullmatch(r"\d{12}", princ) else account_of_arn(princ)
            is_root = princ.endswith(":root") or bool(re.fullmatch(r"\d{12}", princ))
            if p_acct and p_acct != role.account:
                kind = "cross-account"
                org = _cond_values(conds, "aws:principalorgid")
                if not ext_ids and not org:
                    weak.append(("CD001", "critical" if is_root else "high",
                                 "cross-account trust with no sts:ExternalId — "
                                 "classic confused deputy"))
                if is_root:
                    weak.append(("CD010", "high",
                                 "account-root principal: EVERY identity in the "
                                 "vendor account is trusted, not one vendor role"))
                for op, v in ext:
                    if "like" in op.lower() and ("*" in v or "?" in v):
                        weak.append(("CD003", "critical",
                                     f"ExternalId matched with {op} '{v}' — "
                                     "wildcard makes the secret check vacuous"))
                    for reason in external_id_quality(
                            v, role_account=role.account,
                            principal_account=p_acct or "", role_name=role.name):
                        weak.append(("CD004", "high",
                                     f"weak ExternalId '{v}': {reason}"))
                if len(ext_ids) > 1:
                    weak.append(("CD004", "medium",
                                 f"{len(ext_ids)} ExternalId values accepted — "
                                 "each extra value widens the deputy surface"))
            elif p_acct == role.account:
                kind = "same-account"
            else:
                kind = "cross-account"
                weak.append(("CD001", "medium",
                             f"unparseable AWS principal '{princ}' — review manually"))
        return Edge(source=princ, target=role.arn, kind=kind,
                    external_ids=ext_ids, conditions=conds, weaknesses=weak,
                    blocked_by_deny=self._deny_blocks(role, princ))

    def _external_id_reuse(self):
        by_value = defaultdict(list)
        for e in self.edges:
            for v in e.external_ids:
                by_value[v].append(e)
        for v, edges in by_value.items():
            targets = {e.target for e in edges}
            sources = {e.source for e in edges}
            if len(targets) > 1:
                for e in edges:
                    e.weaknesses.append(
                        ("CD005", "high",
                         f"ExternalId reused across {len(targets)} roles"
                         + (f" / {len(sources)} principals" if len(sources) > 1 else "")
                         + " — learning it once unlocks every role"))

    # ---------- path analysis ----------
    def _adjacency(self, removed: frozenset = frozenset()):
        adj = defaultdict(list)
        for i, e in enumerate(self.edges):
            if i in removed or not e.exploitable:
                continue
            adj[e.source].append((e.target, i))
            # holding a role also lets you use its identity-policy edges,
            # which are already edges sourced at that role arn; and a
            # same-account trust from a known role is traversable too.
        return adj

    def entry_points(self):
        """Sources that are not roles we control: external/vendor/service/
        federated/wildcard principals, plus internal roles with no inbound
        exploitable edge (assumed starting footholds)."""
        role_arns = set(self.roles)
        entries = []
        for e in self.edges:
            if e.exploitable and e.source not in role_arns \
                    and e.source not in entries:
                entries.append(e.source)
        return entries

    def attack_paths(self, removed: frozenset = frozenset(),
                     max_paths: int = 200):
        """Shortest exploitable path from each entry to each privileged
        role (admin or privilege_score >= 50). Returns list of dicts."""
        adj = self._adjacency(removed)
        paths = []
        for entry in self.entry_points():
            # BFS keeping one shortest parent per node
            parent = {entry: None}
            edge_used = {}
            q = deque([entry])
            while q:
                node = q.popleft()
                for nxt, ei in adj.get(node, []):
                    if nxt not in parent:
                        parent[nxt] = node
                        edge_used[nxt] = ei
                        q.append(nxt)
            for arn, role in self.roles.items():
                if arn not in parent or arn == entry:
                    continue
                if not (role.is_admin or role.privilege_score >= 50):
                    continue
                chain, cur, eis = [], arn, []
                while cur is not None:
                    chain.append(cur)
                    if cur in edge_used:
                        eis.append(edge_used[cur])
                    cur = parent[cur]
                chain.reverse(); eis.reverse()
                paths.append({
                    "entry": entry, "target": arn,
                    "target_name": role.name, "is_admin": role.is_admin,
                    "privilege_score": role.privilege_score,
                    "hops": len(chain) - 1, "chain": chain,
                    "edge_indexes": eis,
                    "laundering": len(chain) > 2,
                })
                if len(paths) >= max_paths:
                    return paths
        return sorted(paths, key=lambda p: (not p["is_admin"], p["hops"]))

    def what_if_fixes(self):
        """Rank single-edge fixes by privileged paths eliminated."""
        base = self.attack_paths()
        if not base:
            return []
        candidate_edges = sorted({ei for p in base for ei in p["edge_indexes"]})
        ranked = []
        for ei in candidate_edges:
            after = self.attack_paths(removed=frozenset({ei}))
            e = self.edges[ei]
            ranked.append({
                "edge_index": ei, "source": e.source, "target": e.target,
                "kind": e.kind,
                "paths_eliminated": len(base) - len(after),
                "paths_remaining": len(after),
                "fix": self._fix_hint(e),
            })
        return sorted(ranked, key=lambda r: -r["paths_eliminated"])

    @staticmethod
    def _fix_hint(e: Edge) -> str:
        codes = {c for c, _, _ in e.weaknesses}
        if "CD002" in codes:
            return "Replace Principal '*' with the exact principal ARN"
        if "CD003" in codes or "CD004" in codes or "CD005" in codes:
            return "Rotate to a unique UUIDv4 ExternalId, StringEquals only"
        if "CD001" in codes or "CD010" in codes:
            return "Add sts:ExternalId (unique UUID) and trust one vendor role, not root"
        if "CD007" in codes or "CD008" in codes:
            return "Pin aws:SourceArn to the exact resource ARN (+ SourceAccount)"
        if "CD009" in codes:
            return "Pin OIDC :sub to repo:ORG/REPO:ref:refs/heads/BRANCH and set :aud"
        if e.kind in ("identity-policy", "same-account"):
            return ("Remove the source principal from the target trust policy "
                    "and/or narrow sts:AssumeRole on the source role")
        return "Remove this trust or add a binding condition"

    # ---------- findings ----------
    def analyze(self) -> dict:
        findings = []
        for e in self.edges:
            if e.blocked_by_deny:
                continue
            for code, sev, msg in e.weaknesses:
                findings.append({"code": code, "severity": sev,
                                 "source": e.source, "target": e.target,
                                 "kind": e.kind, "message": msg,
                                 "fix": self._fix_hint(e)})
        paths = self.attack_paths()
        for p in paths:
            if p["laundering"]:
                findings.append({
                    "code": "CD011", "severity": "critical" if p["is_admin"] else "high",
                    "source": p["entry"], "target": p["target"], "kind": "path",
                    "message": ("trust laundering: " + " -> ".join(
                        self.roles[c].name if c in self.roles else c
                        for c in p["chain"])
                        + f" reaches {'ADMIN' if p['is_admin'] else 'privileged'} "
                          f"role in {p['hops']} hops; per-policy checks on the "
                          "final role alone look clean"),
                    "fix": "Break the weakest hop (see what-if ranking)"})
        # permission-boundary escape via chaining
        for e in self.edges:
            src = self.roles.get(e.source)
            dst = self.roles.get(e.target)
            if src and dst and src.permission_boundary and \
                    not dst.permission_boundary and \
                    (dst.is_admin or dst.privilege_score > src.privilege_score):
                findings.append({
                    "code": "CD012", "severity": "high",
                    "source": e.source, "target": e.target, "kind": "boundary",
                    "message": (f"{src.name} has a permission boundary but can "
                                f"assume unbounded {dst.name} "
                                f"(score {src.privilege_score}->{dst.privilege_score}); "
                                "boundaries do not travel across AssumeRole"),
                    "fix": "Boundary must deny sts:AssumeRole to unbounded roles, "
                           "or put a boundary on the target"})
        # dedupe identical findings
        seen, uniq = set(), []
        for f in findings:
            k = (f["code"], f["source"], f["target"], f["message"])
            if k not in seen:
                seen.add(k); uniq.append(f)
        uniq.sort(key=lambda f: -SEVERITY_ORDER[f["severity"]])
        return {
            "accounts": len(self.accounts), "roles": len(self.roles),
            "edges": len(self.edges),
            "exploitable_edges": sum(1 for e in self.edges if e.exploitable),
            "entry_points": self.entry_points(),
            "findings": uniq,
            "attack_paths": paths,
            "what_if_fixes": self.what_if_fixes(),
            "role_privilege": {r.arn: {"name": r.name, "admin": r.is_admin,
                                       "score": r.privilege_score,
                                       "sensitive": r.sensitive_actions()}
                               for r in self.roles.values()},
        }
