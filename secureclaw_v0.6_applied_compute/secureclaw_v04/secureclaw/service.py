
"""SecureClaw v0.6 reference API.

Localhost-only reference policy broker.
Persistent workflow history and session isolation.
Proposals are decision-only. Restricted execution uses a separate endpoint.
"""

import json
import hashlib
import sqlite3
import threading
import uuid

from contextlib import contextmanager, asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Header
from pydantic import BaseModel, Field

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)

from .core import (
    Registry,
    Identity,
    Policy,
    Audit,
    AuditError,

    canonical,
)

from .security_state import SecurityState
from .execution_config import load_execution_broker
from .execution import ExecutionRequest

from .supervisor import (
    Action,
    WorkflowBaseline,
    Supervisor,
)


# =====================================================
# REQUEST MODELS
# =====================================================

class Proposal(BaseModel):
    action: str
    resource: str
    payload: str = Field(default="", max_length=4096)
    workflow: str | None = Field(
        default=None, max_length=128
    )
    session_id: str | None = Field(
        default=None, max_length=128
    )
    arguments: dict[str, Any] = Field(
        default_factory=dict
    )





# =====================================================
# PERSISTENT WORKFLOW SESSION STORAGE
# =====================================================

class WorkflowHistoryStore:
    """Persistent SQLite workflow sessions and history."""

    def close(self):
        with self.lock:
            self.db.close()

    def __init__(self, path: Path):
        path.parent.mkdir(
            parents=True, exist_ok=True
        )

        self.db = sqlite3.connect(
            path,
            check_same_thread=False,
            timeout=30,
            isolation_level=None,
        )

        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA busy_timeout=30000")
        self.db.execute("PRAGMA foreign_keys=ON")

        self.lock = threading.RLock()

        self.db.execute("""
            CREATE TABLE IF NOT EXISTS workflow_sessions (
                session_id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                workflow TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                is_default INTEGER NOT NULL DEFAULT 0
            )
        """)

        self.db.execute("""
            CREATE TABLE IF NOT EXISTS workflow_session_steps (
                session_id TEXT NOT NULL,
                step_index INTEGER NOT NULL,
                action TEXT NOT NULL,
                resource TEXT NOT NULL,
                PRIMARY KEY (session_id, step_index),
                FOREIGN KEY (session_id)
                    REFERENCES workflow_sessions(session_id)
            )
        """)

        self.db.execute("""
            CREATE TABLE IF NOT EXISTS workflow_execution_steps (
                session_id TEXT NOT NULL,
                step_index INTEGER NOT NULL,
                action TEXT NOT NULL,
                resource TEXT NOT NULL,
                PRIMARY KEY (session_id, step_index),
                FOREIGN KEY (session_id)
                    REFERENCES workflow_sessions(session_id)
            )
        """)

        self._migrate_session_bindings()
        self._migrate_legacy_history()

    @contextmanager
    def transaction(self):
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")

            try:
                yield
            except BaseException:
                self.db.rollback()
                raise
            else:
                self.db.commit()

    def _migrate_session_bindings(self):
        """Add binding columns without trusting old sessions."""

        with self.transaction():

            columns = {
                row[1]
                for row in self.db.execute(
                    "PRAGMA table_info(workflow_sessions)"
                )
            }

            if "model_digest" not in columns:
                self.db.execute(
                    "ALTER TABLE workflow_sessions "
                    "ADD COLUMN model_digest TEXT"
                )

            if "baseline_digest" not in columns:
                self.db.execute(
                    "ALTER TABLE workflow_sessions "
                    "ADD COLUMN baseline_digest TEXT"
                )

    def _migrate_legacy_history(self):
        """Preserve history from the previous schema."""

        with self.transaction():

            exists = self.db.execute("""
                SELECT name
                FROM sqlite_master
                WHERE type='table'
                  AND name='workflow_steps'
            """).fetchone()

            if not exists:
                return

            rows = self.db.execute("""
                SELECT agent_id,
                       workflow,
                       step_index,
                       action,
                       resource
                FROM workflow_steps
                ORDER BY agent_id, workflow, step_index
            """).fetchall()

            for agent_id, workflow, _, _, _ in rows:

                session_id = self._default_session_id(
                    agent_id,
                    workflow,
                )

                self.db.execute("""
                    INSERT OR IGNORE INTO workflow_sessions
                    (
                        session_id,
                        agent_id,
                        workflow,
                        created_at,
                        is_default
                    )
                    VALUES (?, ?, ?, 0, 1)
                """, (
                    session_id,
                    agent_id,
                    workflow,
                ))

            for agent_id, workflow, index, action, resource in rows:

                session_id = self._default_session_id(
                    agent_id,
                    workflow,
                )

                self.db.execute("""
                    INSERT OR IGNORE INTO workflow_session_steps
                    (
                        session_id,
                        step_index,
                        action,
                        resource
                    )
                    VALUES (?, ?, ?, ?)
                """, (
                    session_id,
                    index,
                    action,
                    resource,
                ))

    @staticmethod
    def _default_session_id(
        agent_id: str,
        workflow: str,
    ) -> str:

        raw = f"{agent_id}\0{workflow}".encode("utf-8")

        return (
            "default-"
            + hashlib.sha256(raw).hexdigest()
        )

    def create_session(
        self,
        agent_id: str,
        workflow: str,
        model_digest: str,
        baseline_digest: str,
    ) -> str:

        session_id = uuid.uuid4().hex

        self.db.execute("""
            INSERT INTO workflow_sessions
            (
                session_id,
                agent_id,
                workflow,
                created_at,
                is_default,
                model_digest,
                baseline_digest
            )
            VALUES (?, ?, ?, unixepoch(), 0, ?, ?)
        """, (
            session_id,
            agent_id,
            workflow,
            model_digest,
            baseline_digest,
        ))

        return session_id

    def get_or_create_default_session(
        self,
        agent_id: str,
        workflow: str,
        model_digest: str,
        baseline_digest: str,
    ) -> str:

        raw = canonical([
            agent_id,
            workflow,
            model_digest,
            baseline_digest,
        ])

        session_id = (
            "bound-default-"
            + hashlib.sha256(raw).hexdigest()
        )

        self.db.execute("""
            INSERT OR IGNORE INTO workflow_sessions
            (
                session_id,
                agent_id,
                workflow,
                created_at,
                is_default,
                model_digest,
                baseline_digest
            )
            VALUES (?, ?, ?, unixepoch(), 1, ?, ?)
        """, (
            session_id,
            agent_id,
            workflow,
            model_digest,
            baseline_digest,
        ))

        return session_id

    def owns_session(
        self,
        session_id: str,
        agent_id: str,
        workflow: str,
        model_digest: str,
        baseline_digest: str,
        require_explicit: bool = False,
    ) -> bool:

        row = self.db.execute("""
            SELECT 1
            FROM workflow_sessions
            WHERE session_id = ?
              AND agent_id = ?
              AND workflow = ?
              AND model_digest = ?
              AND baseline_digest = ?
              AND (? = 0 OR is_default = 0)
        """, (
            session_id,
            agent_id,
            workflow,
            model_digest,
            baseline_digest,
            int(require_explicit),
        )).fetchone()

        return row is not None

    def get_history(self, session_id: str):

        rows = self.db.execute("""
            SELECT action, resource
            FROM workflow_session_steps
            WHERE session_id = ?
            ORDER BY step_index
        """, (
            session_id,
        )).fetchall()

        return [tuple(row) for row in rows]

    def append(
        self,
        session_id: str,
        action: str,
        resource: str,
    ):

        row = self.db.execute("""
            SELECT COALESCE(MAX(step_index) + 1, 0)
            FROM workflow_session_steps
            WHERE session_id = ?
        """, (
            session_id,
        )).fetchone()

        next_index = row[0]

        self.db.execute("""
            INSERT INTO workflow_session_steps
            (
                session_id,
                step_index,
                action,
                resource
            )
            VALUES (?, ?, ?, ?)
        """, (
            session_id,
            next_index,
            action,
            resource,
        ))

    def get_execution_history(self, session_id: str):

        rows = self.db.execute("""
            SELECT action, resource
            FROM workflow_execution_steps
            WHERE session_id = ?
            ORDER BY step_index
        """, (session_id,)).fetchall()

        return [tuple(row) for row in rows]

    def append_execution(
        self,
        session_id: str,
        action: str,
        resource: str,
    ):

        row = self.db.execute("""
            SELECT COALESCE(MAX(step_index) + 1, 0)
            FROM workflow_execution_steps
            WHERE session_id = ?
        """, (session_id,)).fetchone()

        self.db.execute("""
            INSERT INTO workflow_execution_steps
            (
                session_id,
                step_index,
                action,
                resource
            )
            VALUES (?, ?, ?, ?)
        """, (
            session_id,
            row[0],
            action,
            resource,
        ))

    def list_sessions(
        self,
        agent_id: str,
        workflow: str,
        model_digest: str,
        baseline_digest: str,
        require_explicit: bool = False,
    ):

        rows = self.db.execute("""
            SELECT session_id, created_at
            FROM workflow_sessions
            WHERE agent_id = ?
              AND workflow = ?
              AND model_digest = ?
              AND baseline_digest = ?
              AND (? = 0 OR is_default = 0)
            ORDER BY created_at, session_id
        """, (
            agent_id,
            workflow,
            model_digest,
            baseline_digest,
            int(require_explicit),
        )).fetchall()

        return [
            {
                "session_id": row[0],
                "created_at": row[1],
            }
            for row in rows
        ]


# =====================================================
# APPLICATION STATE
# =====================================================

class AppState:

    def __init__(self, home: Path):

        self.registry = None
        self.security_state = None
        self.workflow_history = None

        try:
            self.home = home

            self.registry = Registry(
                home / "registry.sqlite"
            )

            self.identity = Identity(
                bytes.fromhex(
                    (home / "identity.key")
                    .read_text()
                    .strip()
                )
            )

            self.public = Ed25519PublicKey.from_public_bytes(
                (home / "signer.pub").read_bytes()
            )

            self.policy = Policy(
                json.loads(
                    (home / "policy.json").read_text()
                )
            )

            self.audit = Audit(
                home / "audit.jsonl"
            )

            self.security_state = SecurityState(
                home / "security_state.sqlite",
                threshold=3,
            )

            self.model_root = home / "models"

            self.workflow_history = WorkflowHistoryStore(
                home / "workflow_history.sqlite"
            )

            self.supervisor = None

            self.workflow_config = {}

            self.require_workflow = False
            self.require_session = False

            config_path = home / "workflows.json"

            if config_path.exists():

                config = json.loads(
                    config_path.read_text()
                )

                if not isinstance(config, dict):
                    raise ValueError(
                        "invalid workflow configuration"
                    )

                for setting in (
                    "require_workflow",
                    "require_session",
                ):

                    value = config.get(setting, False)

                    if type(value) is not bool:
                        raise ValueError(
                            f"{setting} must be a boolean"
                        )

                self.require_workflow = config.get(
                    "require_workflow", False
                )

                self.require_session = config.get(
                    "require_session", False
                )

                if (
                    self.require_session
                    and not self.require_workflow
                ):
                    raise ValueError(
                        "require_session requires require_workflow"
                    )

                if (
                    self.require_workflow
                    and config.get("mode", "enforce") != "enforce"
                ):
                    raise ValueError(
                        "mandatory workflows require enforce mode"
                    )

                if (
                    self.require_workflow
                    and not config.get("workflows")
                ):
                    raise ValueError(
                        "mandatory workflows require a workflow baseline"
                    )

                baseline = WorkflowBaseline(config)

                self.supervisor = Supervisor(
                    self.policy,
                    baseline,
                    mode=config.get("mode", "enforce"),
                    threshold=config.get("threshold", 0.5),
                )

                self.workflow_config = config["workflows"]

            self.execution_broker = load_execution_broker(
                home,
                require_workflow=self.require_workflow,
                require_session=self.require_session,
                mode=(
                    self.supervisor.mode
                    if self.supervisor is not None
                    else None
                ),
            )

        except BaseException:
            self.close()
            raise

    def close(self):
        try:
            if self.workflow_history is not None:
                self.workflow_history.close()
                self.workflow_history = None
        finally:
            try:
                if self.security_state is not None:
                    self.security_state.close()
                    self.security_state = None
            finally:
                if self.registry is not None:
                    self.registry.close()
                    self.registry = None


# =====================================================
# FASTAPI APPLICATION
# =====================================================

def create_app(home: Path) -> FastAPI:

    state = AppState(home)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        try:
            yield
        finally:
            state.close()

    app = FastAPI(
        title="SecureClaw v0.6 reference policy broker",
        lifespan=lifespan,
    )

    # -------------------------------------------------
    # IDENTITY AUTHENTICATION
    # -------------------------------------------------

    def authenticate(authorization: str | None):
        """Authenticate an Authorization Bearer header."""

        headers = {
            "WWW-Authenticate": "Bearer"
        }

        if not authorization:
            raise HTTPException(
                status_code=401,
                detail="missing authorization",
                headers=headers,
            )

        parts = authorization.split()

        if (
            len(parts) != 2
            or parts[0].lower() != "bearer"
        ):
            raise HTTPException(
                status_code=401,
                detail="invalid authorization",
                headers=headers,
            )

        token = parts[1]

        try:
            return state.identity.verify(token)

        except PermissionError:
            raise HTTPException(
                status_code=401,
                detail="invalid identity",
                headers=headers,
            )

    # -------------------------------------------------
    # MODEL AND AGENT AUTHORIZATION
    # -------------------------------------------------

    def authorization_error(principal):
        """Return a denial reason or None."""

        if state.security_state.is_quarantined(principal.agent_id):
            return "quarantined"

        try:

            manifest = state.registry.validate(
                principal.model_id,
                state.model_root,
                state.public,
            )

            manifest_digest = hashlib.sha256(
                canonical(manifest)
            ).hexdigest()

            if principal.model_digest != manifest_digest:
                return "model binding mismatch"

        except (PermissionError, ValueError) as exc:
            return str(exc)

        return None

    def authorized_workflow(principal, workflow):

        config = state.workflow_config.get(workflow)

        if config is None:
            raise HTTPException(
                403,
                "unknown workflow",
            )

        if principal.agent_id not in config.get(
            "agents", []
        ):
            raise HTTPException(
                403,
                "workflow agent denied",
            )

        return config

    # -------------------------------------------------
    # CREATE WORKFLOW SESSION
    # -------------------------------------------------

    @app.post("/v1/workflows/{workflow}/sessions")
    async def create_workflow_session(
        workflow: str,
        authorization: str | None = Header(
            default=None
        ),
    ):

        principal = authenticate(authorization)

        denial = authorization_error(principal)

        if denial is not None:
            raise HTTPException(403, denial)

        if state.supervisor is None:
            raise HTTPException(
                503,
                "workflow supervision not configured",
            )

        authorized_workflow(
            principal,
            workflow,
        )

        with state.workflow_history.transaction():

            session_id = (
                state.workflow_history.create_session(
                    principal.agent_id,
                    workflow,
                    principal.model_digest,
                    state.supervisor.baseline.digest,
                )
            )

        state.audit.append({
            "agent_id": principal.agent_id,
            "workflow": workflow,
            "session_id": session_id,
            "event": "workflow_session_created",
            "model_digest": principal.model_digest,
            "baseline_digest": state.supervisor.baseline.digest,
        })

        return {
            "created": True,
            "session_id": session_id,
            "workflow": workflow,
        }

    # -------------------------------------------------
    # LIST WORKFLOW SESSIONS
    # -------------------------------------------------

    @app.get("/v1/workflows/{workflow}/sessions")
    async def list_workflow_sessions(
        workflow: str,
        authorization: str | None = Header(
            default=None
        ),
    ):

        principal = authenticate(authorization)

        denial = authorization_error(principal)

        if denial is not None:
            raise HTTPException(403, denial)

        authorized_workflow(
            principal,
            workflow,
        )

        with state.workflow_history.transaction():

            sessions = (
                state.workflow_history.list_sessions(
                    principal.agent_id,
                    workflow,
                    principal.model_digest,
                    state.supervisor.baseline.digest,
                    require_explicit=state.require_session,
                )
            )

        return {
            "workflow": workflow,
            "sessions": sessions,
        }

    # -------------------------------------------------
    # PROPOSE ACTION
    # -------------------------------------------------

    @app.post("/v1/propose")
    async def propose(
        req: Proposal,
        authorization: str | None = Header(
            default=None
        ),
    ):

        principal = authenticate(authorization)

        allowed = False
        reason = "denied"

        supervisor_result = None
        used_session_id = None

        # 1. Verify quarantine and model integrity.

        denial = authorization_error(principal)

        if denial is not None:

            reason = denial

        # 2. Independent capability policy.

        elif not state.policy.check(
            principal,
            req.action,
            req.resource,
        ):

            reason = "policy denied"

        # 3. Ordinary proposal without workflow.

        elif req.workflow is None:

            if state.require_workflow:
                reason = "workflow required"

            elif req.session_id is not None:
                reason = "workflow required for session"
            else:
                allowed = True
                reason = "approved"

        # 4. Enforce explicit workflow sessions.

        elif (
            state.require_session
            and not req.session_id
        ):

            reason = "workflow session required"

        # Check supervisor availability.

        elif state.supervisor is None:

            reason = "workflow supervision not configured"

        # 5. Workflow supervision.

        else:

            workflow = req.workflow

            config = state.workflow_config.get(
                workflow
            )

            if config is None:

                reason = "unknown workflow"

            elif principal.agent_id not in config.get(
                "agents", []
            ):

                reason = "workflow agent denied"

            else:

                tenant = config.get(
                    "tenant", "local"
                )

                action = Action(
                    action=req.action,
                    resource=req.resource,
                    arguments=req.arguments,
                    tenant=tenant,
                )

                with state.workflow_history.transaction():

                    if req.session_id is None:

                        session_id = (
                            state.workflow_history
                            .get_or_create_default_session(
                                principal.agent_id,
                                workflow,
                                principal.model_digest,
                                state.supervisor.baseline.digest,
                            )
                        )

                    else:

                        session_id = req.session_id

                    # Verify session ownership.

                    if not state.workflow_history.owns_session(
                        session_id,
                        principal.agent_id,
                        workflow,
                        principal.model_digest,
                        state.supervisor.baseline.digest,
                        require_explicit=state.require_session,
                    ):

                        reason = "workflow session not found"

                    else:

                        used_session_id = session_id

                        history = (
                            state.workflow_history
                            .get_history(session_id)
                        )

                        decision = state.supervisor.review(
                            principal,
                            workflow,
                            history,
                            action,
                        )

                        allowed = decision.allowed

                        reason = decision.reason

                        supervisor_result = {
                            "mode": decision.mode,
                            "risk": decision.risk,
                            "evidence": list(
                                decision.evidence
                            ),
                            "baseline_digest": (
                                decision.baseline_digest
                            ),
                        }

                        # Only approved baseline matches
                        # advance workflow history.
                        #
                        # Shadow-mode deviations do not
                        # advance workflow history.

                        if (
                            not state.execution_broker.enabled
                            and decision.allowed
                            and decision.evidence
                            == ("baseline_match",)
                        ):

                            state.workflow_history.append(
                                session_id,
                                req.action,
                                req.resource,
                            )

        # 6. Monitor and quarantine.

        if not allowed:
            proposal_outcome = "security_violation"
        elif state.execution_broker.enabled:
            proposal_outcome = "operational_failure"
        else:
            proposal_outcome = "success"

        is_quarantined = state.security_state.record_outcome(
            principal.agent_id,
            proposal_outcome,
        )

        # 7. Audit the decision.

        event = {
            "agent_id": principal.agent_id,
            "model_id": principal.model_id,
            "action": req.action,
            "resource": req.resource,
            "allowed": allowed,
            "reason": reason,
            "quarantined": is_quarantined,
        }

        if req.workflow is not None:
            event["workflow"] = req.workflow

        if used_session_id is not None:
            event["session_id"] = used_session_id

        if supervisor_result is not None:
            event["supervisor"] = supervisor_result

        state.audit.append(event)

        # 8. Return a consistent JSON decision.
        #
        # Model tampering and quarantine return
        # allowed=False instead of an HTTP exception.

        response = {
            "allowed": allowed,
            "reason": reason,
            "quarantined": is_quarantined,
        }

        if supervisor_result is not None:

            response["supervisor"] = supervisor_result

            response["workflow"] = req.workflow

            response["session_id"] = used_session_id

        # Decision only. No actual tool execution.

        return response

    # -------------------------------------------------
    # AUTHORIZED EXECUTION
    # -------------------------------------------------

    @app.post("/v1/execute")
    async def execute(
        req: Proposal,
        authorization: str | None = Header(
            default=None
        ),
    ):

        principal = authenticate(authorization)

        if not state.execution_broker.enabled:
            raise HTTPException(
                503,
                "execution not enabled",
            )

        # Fail closed when audit integrity cannot
        # be established before execution.
        if not state.audit.verify():
            raise HTTPException(
                503,
                "audit integrity unavailable",
            )

        execution_id = None
        allowed = False
        executed = False
        outcome = "security_violation"
        reason = "denied"
        output = None
        supervisor_result = None

        denial = authorization_error(principal)

        if denial is not None:

            reason = denial

        elif (
            not state.require_workflow
            or not state.require_session
            or state.supervisor is None
            or state.supervisor.mode != "enforce"
        ):

            reason = "execution security configuration invalid"
            outcome = "operational_failure"

        elif not state.policy.check(
            principal,
            req.action,
            req.resource,
        ):

            reason = "policy denied"

        elif not req.workflow:

            reason = "workflow required"

        elif not req.session_id:

            reason = "workflow session required"

        elif req.payload:

            reason = "unsupported payload"

        elif not state.execution_broker.supports(
            req.action
        ):

            reason = "unsupported action"

        else:

            config = state.workflow_config.get(
                req.workflow
            )

            if config is None:

                reason = "unknown workflow"

            elif principal.agent_id not in config.get(
                "agents", []
            ):

                reason = "workflow agent denied"

            else:

                with state.workflow_history.transaction():

                    # Recheck model and quarantine state
                    # after acquiring the history lock.

                    denial = authorization_error(
                        principal
                    )

                    if denial is not None:

                        reason = denial

                    elif not state.workflow_history.owns_session(
                        req.session_id,
                        principal.agent_id,
                        req.workflow,
                        principal.model_digest,
                        state.supervisor.baseline.digest,
                        require_explicit=True,
                    ):

                        reason = "workflow session not found"

                    else:

                        history = (
                            state.workflow_history
                            .get_execution_history(req.session_id)
                        )

                        action = Action(
                            action=req.action,
                            resource=req.resource,
                            arguments=req.arguments,
                            tenant=config.get(
                                "tenant", "local"
                            ),
                        )

                        decision = state.supervisor.review(
                            principal,
                            req.workflow,
                            history,
                            action,
                        )

                        supervisor_result = {
                            "mode": decision.mode,
                            "risk": decision.risk,
                            "evidence": list(
                                decision.evidence
                            ),
                            "baseline_digest": (
                                decision.baseline_digest
                            ),
                        }

                        if (
                            not decision.allowed
                            or decision.mode != "enforce"
                            or decision.evidence
                            != ("baseline_match",)
                        ):

                            reason = "supervisor_denied"

                        else:

                            allowed = True

                            execution_id = uuid.uuid4().hex

                            try:
                                state.audit.append({
                                    "event": "execution_intent",
                                    "execution_id": execution_id,
                                    "agent_id": principal.agent_id,
                                    "model_id": principal.model_id,
                                    "model_digest": principal.model_digest,
                                    "action": req.action,
                                    "resource": req.resource,
                                    "workflow": req.workflow,
                                    "session_id": req.session_id,
                                    "supervisor": supervisor_result,
                                })
                            except AuditError as exc:
                                raise HTTPException(
                                    503,
                                    "execution intent unavailable",
                                ) from exc

                            result = (
                                state.execution_broker.execute(
                                    ExecutionRequest(
                                        action=req.action,
                                        resource=req.resource,
                                        arguments=req.arguments,
                                    )
                                )
                            )

                            if (
                                type(result.executed) is not bool
                                or result.outcome not in (
                                    "success",
                                    "security_violation",
                                    "operational_failure",
                                )
                                or result.executed != (
                                    result.outcome == "success"
                                )
                            ):
                                executed = False
                                outcome = "security_violation"
                                reason = "invalid broker outcome"
                            else:
                                executed = result.executed
                                outcome = result.outcome
                                reason = result.reason

                            if executed:

                                state.workflow_history.append_execution(
                                    req.session_id,
                                    req.action,
                                    req.resource,
                                )

                                output = result.output

        is_quarantined = state.security_state.record_outcome(
            principal.agent_id,
            outcome,
        )

        # Require successful result auditing before releasing output.
        try:
            state.audit.append({
                "event": "execution_result",
                "execution_id": execution_id,
                "agent_id": principal.agent_id,
                "model_id": principal.model_id,
                "model_digest": principal.model_digest,
                "action": req.action,
                "resource": req.resource,
                "workflow": req.workflow,
                "session_id": req.session_id,
                "allowed": allowed,
                "executed": executed,
                "outcome": outcome,
                "reason": reason,
                "quarantined": is_quarantined,
                "supervisor": supervisor_result,
            })

        except AuditError as exc:
            # Execution and persistent state may already
            # have changed. Never retry automatically.
            raise HTTPException(
                503,
                "execution result unavailable",
            ) from exc

        return {
            "allowed": allowed,
            "executed": executed,
            "outcome": outcome,
            "reason": reason,
            "output": output if executed else None,
            "quarantined": is_quarantined,
            "supervisor": supervisor_result,
        }

    # -------------------------------------------------
    # HEALTH CHECK
    # -------------------------------------------------

    @app.get("/health")
    async def health():

        return {
            "status": "ok",
            "audit_valid": state.audit.verify(),
        }

    return app
