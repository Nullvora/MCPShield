# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Nullvora Inc.
"""Experimental deterministic data-domain contracts for a trusted, shared host session.

Tracks potential exposure at authorized dispatch, not semantic data lineage.
"""
from __future__ import annotations

import copy
import re
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from mcpshield.proxy.policy import argument_digest
from mcpshield.proxy.runstate import RunLedger

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_HASH = re.compile(r"sha256:[a-f0-9]{64}\Z")


def _identifier(value: Any) -> bool:
    return type(value) is str and _ID.fullmatch(value) is not None


def _domains(value: Any) -> frozenset[str]:
    if type(value) is not list or len(value) > 128 or not all(_identifier(x) for x in value):
        raise ValueError("invalid data domain list")
    result = frozenset(value)
    if len(result) != len(value):
        raise ValueError("duplicate data domain")
    return result


@dataclass(frozen=True)
class ContractRule:
    definition_sha256: str
    reads: frozenset[str]
    accepts: frozenset[str]
    forbidden_combinations: tuple[frozenset[str], ...]
    requires_grant: bool


class DataGovernance:
    """Monotonic exposure for one trusted root run, optionally backed by SQLite.

    Share this instance or the same authenticated ledger across guarded servers. The host must
    authenticate the run, isolate resources and prevent alternate dispatch paths.
    """

    def __init__(self, contract: Mapping[str, Any], *, principal: str, root_session: str,
                 ledger: RunLedger | None = None):
        contract = copy.deepcopy(dict(contract))
        if not _identifier(principal) or not _identifier(root_session):
            raise ValueError("invalid trusted governance context")
        if set(contract) != {"version", "domains", "tools"} or type(contract["version"]) is not int or contract["version"] != 1:
            raise ValueError("invalid contract version or fields")
        domains = _domains(contract["domains"])
        tools = contract["tools"]
        if not domains or type(tools) is not list or not 0 < len(tools) <= 1024:
            raise ValueError("invalid contract tools")
        rules: dict[tuple[str, str], ContractRule] = {}
        for item in tools:
            required = {"server", "tool", "definition_sha256", "reads", "accepts", "forbidden_combinations"}
            if (type(item) is not dict or set(item) - {"requires_grant"} != required
                    or type(item.get("requires_grant", False)) is not bool):
                raise ValueError("invalid contract tool fields")
            server, tool, digest = item["server"], item["tool"], item["definition_sha256"]
            if not _identifier(server) or not _identifier(tool) or type(digest) is not str or not _HASH.fullmatch(digest):
                raise ValueError("invalid contract tool binding")
            reads, accepts = _domains(item["reads"]), _domains(item["accepts"])
            raw = item["forbidden_combinations"]
            if type(raw) is not list or len(raw) > 128:
                raise ValueError("invalid composition constraints")
            prohibited = tuple(_domains(c) for c in raw)
            if (not reads <= domains or not accepts <= domains or any(len(c) < 2 or not c <= accepts for c in prohibited)
                    or len(set(prohibited)) != len(prohibited) or (server, tool) in rules):
                raise ValueError("invalid, duplicate or unknown contract domains")
            rules[(server, tool)] = ContractRule(digest, reads, accepts, prohibited, item.get("requires_grant", False))
        self.contract_digest = argument_digest(dict(contract))
        if ledger is not None:
            if (type(ledger) is not RunLedger or ledger.binding.principal != principal
                    or ledger.binding.root_session != root_session or ledger.binding.contract_digest != self.contract_digest):
                raise ValueError("wrong signed contract or root context")
            if not ledger.snapshot().exposure <= domains:
                raise ValueError("invalid exposure state")
        self._ledger = ledger
        self._principal = principal
        self._root_session = root_session
        self._rules = MappingProxyType(rules)
        self._seen: set[str] = set()
        self._mutex = threading.Lock()

    @property
    def principal(self) -> str:
        return self._principal

    @property
    def root_session(self) -> str:
        return self._root_session

    @property
    def ledger(self) -> RunLedger | None:
        return self._ledger

    @property
    def exposure(self) -> frozenset[str]:
        if self._ledger is not None:
            return self._ledger.snapshot().exposure
        with self._mutex:
            return frozenset(self._seen)

    def requires_grant(self, server: str, tool: str) -> bool:
        rule = self._rules.get((server, tool))
        return rule is not None and rule.requires_grant

    def validate_pins(self, server: str, pins: Mapping[str, Any]) -> None:
        configured = {tool: rule for (name, tool), rule in self._rules.items() if name == server}
        if not configured:
            raise ValueError("no data contract for server")
        for tool, rule in configured.items():
            definition = pins.get(tool, {}).get("definition")
            if (not isinstance(definition, dict) or definition.get("name") != tool
                    or argument_digest(definition) != rule.definition_sha256):
                raise ValueError("data contract requires reviewed complete definitions")

    def decide(self, server: str, tool: str, live: dict[str, Any], *, commit: bool = False) -> str | None:
        """Return a fixed denial code or None; reserve potential source exposure atomically."""
        rule = self._rules.get((server, tool))
        if rule is None:
            return "contract_unknown_tool"
        if argument_digest(live) != rule.definition_sha256:
            return "contract_definition_mismatch"

        def evaluate(seen: frozenset[str]) -> str | None:
            if not seen <= rule.accepts:
                return "contract_domain_denied"
            if any(group <= seen for group in rule.forbidden_combinations):
                return "contract_composition_denied"
            return None

        if self._ledger is not None:
            return self._ledger.check(evaluate, rule.reads, commit=commit)
        with self._mutex:
            reason = evaluate(frozenset(self._seen))
            if commit and reason is None:
                self._seen.update(rule.reads)
            return reason
