"""SecureClaw restricted execution broker.

Phase 12C: hardened read-only workspace access.
"""

import os
import errno
import stat

from pathlib import Path
from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class ExecutionRequest:

    action: str
    resource: str
    arguments: dict = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ExecutionResult:

    executed: bool
    action: str
    resource: str
    reason: str
    output: str | None = None
    outcome: str = "security_violation"


class ExecutionBroker:

    SUPPORTED_ACTIONS = frozenset({
        "file.read",
    })

    MAX_ACTION_LENGTH = 64
    MAX_RESOURCE_LENGTH = 1024
    MAX_FILE_BYTES = 64 * 1024
    MAX_PATH_COMPONENTS = 32

    def __init__(
        self,
        workspace: Path | None = None,
        *,
        enabled: bool = False,
    ):

        if type(enabled) is not bool:
            raise ValueError(
                "enabled must be a boolean"
            )

        if enabled and workspace is None:
            raise ValueError(
                "workspace required when execution is enabled"
            )

        self.workspace = (
            Path(workspace).absolute()
            if workspace is not None
            else None
        )

        self.enabled = enabled

    def supported_actions(self) -> tuple[str, ...]:

        return tuple(sorted(self.SUPPORTED_ACTIONS))

    def supports(self, action: str) -> bool:

        return (
            isinstance(action, str)
            and action in self.SUPPORTED_ACTIONS
        )

    def _reject(
        self,
        request: ExecutionRequest,
        reason: str,
        *,
        outcome: str = "security_violation",
    ) -> ExecutionResult:

        return ExecutionResult(
            executed=False,
            action=request.action,
            resource=request.resource,
            reason=reason,
            output=None,
            outcome=outcome,
        )

    def _resource_parts(
        self,
        resource: str,
    ) -> list[str]:

        if resource.startswith("/"):
            raise ValueError("unsafe resource path")

        if "\\" in resource:
            raise ValueError("unsafe resource path")

        parts = resource.split("/")

        if len(parts) > self.MAX_PATH_COMPONENTS:
            raise ValueError("unsafe resource path")

        if any(
            part in ("", ".", "..")
            for part in parts
        ):
            raise ValueError("unsafe resource path")

        if any(
            ord(char) < 32 or ord(char) == 127
            for char in resource
        ):
            raise ValueError("unsafe resource path")

        return parts

    def _open_workspace(self, flags):

        if self.workspace is None:
            raise ValueError("workspace unavailable")

        if ".." in self.workspace.parts:
            raise ValueError("unsafe workspace path")

        fd = os.open("/", flags)

        try:
            for component in self.workspace.parts[1:]:
                next_fd = os.open(
                    component,
                    flags,
                    dir_fd=fd,
                )

                os.close(fd)
                fd = next_fd

            self._check_directory(fd)

            return fd

        except BaseException:
            os.close(fd)
            raise

    def _check_directory(self, fd):

        metadata = os.fstat(fd)

        if not stat.S_ISDIR(metadata.st_mode):
            raise ValueError("invalid directory")

        if metadata.st_uid != os.geteuid():
            raise ValueError("untrusted directory owner")

        if metadata.st_mode & 0o022:
            raise ValueError("unsafe directory permissions")

    @staticmethod
    def _file_identity(metadata):

        return (
            metadata.st_dev,
            metadata.st_ino,
        )

    @staticmethod
    def _file_snapshot(metadata):

        return (
            metadata.st_dev,
            metadata.st_ino,
            metadata.st_mode,
            metadata.st_uid,
            metadata.st_gid,
            metadata.st_nlink,
            metadata.st_size,
            metadata.st_mtime_ns,
            metadata.st_ctime_ns,
        )

    def _read_file(
        self,
        request: ExecutionRequest,
    ) -> ExecutionResult:

        try:

            parts = self._resource_parts(
                request.resource
            )

        except ValueError:

            return self._reject(
                request,
                "unsafe resource path",
            )

        required_flags = (
            "O_NOFOLLOW",
            "O_DIRECTORY",
            "O_CLOEXEC",
            "O_NONBLOCK",
        )

        if (
            not all(
                hasattr(os, flag)
                for flag in required_flags
            )
            or os.open not in os.supports_dir_fd
            or os.stat not in os.supports_dir_fd
            or os.stat not in os.supports_follow_symlinks
            or not hasattr(os, "geteuid")
        ):

            return self._reject(
                request,
                "filesystem security unavailable",
                outcome="operational_failure",
            )

        directory_flags = (
            os.O_RDONLY
            | os.O_DIRECTORY
            | os.O_NOFOLLOW
            | os.O_CLOEXEC
        )

        file_flags = (
            os.O_RDONLY
            | os.O_NOFOLLOW
            | os.O_CLOEXEC
            | os.O_NONBLOCK
        )

        directory_fd = None
        file_fd = None

        try:

            # Open the administrator-configured root.
            directory_fd = self._open_workspace(
                directory_flags
            )

            workspace_device = os.fstat(
                directory_fd
            ).st_dev

            # Walk each directory using an already
            # opened directory descriptor.
            for component in parts[:-1]:

                next_fd = os.open(
                    component,
                    directory_flags,
                    dir_fd=directory_fd,
                )

                os.close(directory_fd)
                directory_fd = next_fd

                self._check_directory(directory_fd)

                if os.fstat(directory_fd).st_dev != workspace_device:
                    raise ValueError("filesystem boundary crossed")

            preliminary = os.stat(
                parts[-1],
                dir_fd=directory_fd,
                follow_symlinks=False,
            )

            if not stat.S_ISREG(preliminary.st_mode):
                return self._reject(
                    request,
                    "not a regular file",
                )

            if preliminary.st_dev != workspace_device:
                return self._reject(
                    request,
                    "filesystem access denied",
                )

            # Open the final resource without following
            # a symbolic link.
            file_fd = os.open(
                parts[-1],
                file_flags,
                dir_fd=directory_fd,
            )

            metadata = os.fstat(file_fd)

            if self._file_identity(preliminary) != self._file_identity(metadata):
                return self._reject(
                    request,
                    "resource changed",
                )

            if metadata.st_uid != os.geteuid():
                return self._reject(
                    request,
                    "filesystem access denied",
                )

            if metadata.st_mode & 0o022:
                return self._reject(
                    request,
                    "filesystem access denied",
                )

            if not stat.S_ISREG(metadata.st_mode):

                return self._reject(
                    request,
                    "not a regular file",
                )

            if metadata.st_nlink != 1:

                return self._reject(
                    request,
                    "hard-linked file rejected",
                )

            if metadata.st_size > self.MAX_FILE_BYTES:

                return self._reject(
                    request,
                    "file size limit exceeded",
                )

            # Enforce the limit during reading too,
            # even if the file grows after fstat().
            content = bytearray()

            while len(content) <= self.MAX_FILE_BYTES:

                remaining = (
                    self.MAX_FILE_BYTES
                    + 1
                    - len(content)
                )

                chunk = os.read(
                    file_fd,
                    min(8192, remaining),
                )

                if not chunk:
                    break

                content.extend(chunk)

                if len(content) > self.MAX_FILE_BYTES:

                    return self._reject(
                        request,
                        "file size limit exceeded",
                    )

            final_metadata = os.fstat(file_fd)

            if self._file_snapshot(metadata) != self._file_snapshot(final_metadata):
                return self._reject(
                    request,
                    "resource changed",
                )

            try:

                output = content.decode("utf-8")

            except UnicodeDecodeError:

                return self._reject(
                    request,
                    "invalid text encoding",
                    outcome="operational_failure",
                )

            return ExecutionResult(
                executed=True,
                action=request.action,
                resource=request.resource,
                reason="file read completed",
                output=output,
                outcome="success",
            )

        except FileNotFoundError:

            return self._reject(
                request,
                "resource not found",
                outcome="operational_failure",
            )

        except OSError as exc:

            return self._reject(
                request,
                "filesystem access denied",
                outcome=(
                    "operational_failure"
                    if exc.errno == errno.EIO
                    else "security_violation"
                ),
            )

        except ValueError:

            # Do not expose internal filesystem paths
            # or operating-system error details.
            return self._reject(
                request,
                "filesystem access denied",
            )

        finally:

            if file_fd is not None:
                os.close(file_fd)

            if directory_fd is not None:
                os.close(directory_fd)

    def execute(
        self,
        request: ExecutionRequest,
    ) -> ExecutionResult:

        if not isinstance(request, ExecutionRequest):

            raise TypeError(
                "request must be an ExecutionRequest"
            )

        if (
            not isinstance(request.action, str)
            or not request.action
            or len(request.action)
            > self.MAX_ACTION_LENGTH
        ):

            return self._reject(
                request,
                "invalid action",
            )

        if not self.supports(request.action):

            return self._reject(
                request,
                "unsupported action",
            )

        if (
            not isinstance(request.resource, str)
            or not request.resource.strip()
            or len(request.resource)
            > self.MAX_RESOURCE_LENGTH
            or "\x00" in request.resource
        ):

            return self._reject(
                request,
                "invalid resource",
            )

        if not isinstance(request.arguments, dict):

            return self._reject(
                request,
                "invalid arguments",
            )

        if request.arguments:

            return self._reject(
                request,
                "unsupported arguments",
            )

        if not self.enabled:

            return self._reject(
                request,
                "execution not enabled",
                outcome="operational_failure",
            )

        if request.action == "file.read":

            return self._read_file(request)

        return self._reject(
            request,
            "unsupported action",
        )
