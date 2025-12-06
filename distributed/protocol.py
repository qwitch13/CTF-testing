"""
Distributed CTF Cracker - Communication Protocol
Defines message types and serialization for node communication.
"""

import json
import hashlib
import time
import uuid
from dataclasses import dataclass, field, asdict
from typing import Dict, Any, Optional, List
from enum import Enum
import msgpack
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64


class MessageType(Enum):
    """Types of messages in the protocol"""
    # Node management
    REGISTER = "register"
    UNREGISTER = "unregister"
    HEARTBEAT = "heartbeat"
    HEARTBEAT_ACK = "heartbeat_ack"
    NODE_STATUS = "node_status"

    # Task management
    TASK_SUBMIT = "task_submit"
    TASK_ASSIGN = "task_assign"
    TASK_ACCEPT = "task_accept"
    TASK_REJECT = "task_reject"
    TASK_PROGRESS = "task_progress"
    TASK_RESULT = "task_result"
    TASK_FAILED = "task_failed"
    TASK_CANCEL = "task_cancel"

    # Data transfer
    CHUNK_REQUEST = "chunk_request"
    CHUNK_RESPONSE = "chunk_response"
    CHECKPOINT_SAVE = "checkpoint_save"
    CHECKPOINT_LOAD = "checkpoint_load"

    # Coordination
    SYNC_REQUEST = "sync_request"
    SYNC_RESPONSE = "sync_response"
    BROADCAST = "broadcast"

    # Errors
    ERROR = "error"
    ACK = "ack"


class TaskType(Enum):
    """Types of distributed tasks"""
    RSA_FACTOR_TRIAL = "rsa_factor_trial"
    RSA_FACTOR_POLLARD_RHO = "rsa_factor_pollard_rho"
    RSA_FACTOR_POLLARD_PM1 = "rsa_factor_pollard_pm1"
    RSA_FACTOR_ECM = "rsa_factor_ecm"
    RSA_FACTOR_QUADRATIC_SIEVE = "rsa_factor_qs"
    RSA_WIENER = "rsa_wiener"
    DISCRETE_LOG = "discrete_log"
    HASH_CRACK = "hash_crack"
    CUSTOM = "custom"


class TaskStatus(Enum):
    """Status of a task"""
    PENDING = "pending"
    ASSIGNED = "assigned"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class Message:
    """Base message structure"""
    msg_type: MessageType
    sender_id: str
    timestamp: float = field(default_factory=time.time)
    msg_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    payload: Dict[str, Any] = field(default_factory=dict)
    signature: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "msg_type": self.msg_type.value,
            "sender_id": self.sender_id,
            "timestamp": self.timestamp,
            "msg_id": self.msg_id,
            "payload": self.payload,
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Message":
        return cls(
            msg_type=MessageType(data["msg_type"]),
            sender_id=data["sender_id"],
            timestamp=data["timestamp"],
            msg_id=data["msg_id"],
            payload=data.get("payload", {}),
            signature=data.get("signature"),
        )

    def sign(self, key: bytes):
        """Sign the message"""
        content = f"{self.msg_type.value}:{self.sender_id}:{self.timestamp}:{json.dumps(self.payload, sort_keys=True)}"
        self.signature = hashlib.sha256(content.encode() + key).hexdigest()

    def verify(self, key: bytes) -> bool:
        """Verify message signature"""
        content = f"{self.msg_type.value}:{self.sender_id}:{self.timestamp}:{json.dumps(self.payload, sort_keys=True)}"
        expected = hashlib.sha256(content.encode() + key).hexdigest()
        return self.signature == expected


@dataclass
class TaskDefinition:
    """Definition of a distributed task"""
    task_id: str
    task_type: TaskType
    priority: int = 5  # 1-10, higher = more important
    params: Dict[str, Any] = field(default_factory=dict)
    chunks: List[Dict[str, Any]] = field(default_factory=list)
    dependencies: List[str] = field(default_factory=list)
    timeout: int = 3600
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "task_type": self.task_type.value,
            "priority": self.priority,
            "params": self.params,
            "chunks": self.chunks,
            "dependencies": self.dependencies,
            "timeout": self.timeout,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TaskDefinition":
        return cls(
            task_id=data["task_id"],
            task_type=TaskType(data["task_type"]),
            priority=data.get("priority", 5),
            params=data.get("params", {}),
            chunks=data.get("chunks", []),
            dependencies=data.get("dependencies", []),
            timeout=data.get("timeout", 3600),
            created_at=data.get("created_at", time.time()),
        )


@dataclass
class TaskChunk:
    """A chunk of work for a task"""
    chunk_id: str
    task_id: str
    chunk_index: int
    params: Dict[str, Any]  # Chunk-specific parameters (e.g., range_start, range_end)
    status: TaskStatus = TaskStatus.PENDING
    assigned_to: Optional[str] = None
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    result: Optional[Any] = None
    error: Optional[str] = None
    progress: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "chunk_id": self.chunk_id,
            "task_id": self.task_id,
            "chunk_index": self.chunk_index,
            "params": self.params,
            "status": self.status.value,
            "assigned_to": self.assigned_to,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "result": self.result,
            "error": self.error,
            "progress": self.progress,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TaskChunk":
        return cls(
            chunk_id=data["chunk_id"],
            task_id=data["task_id"],
            chunk_index=data["chunk_index"],
            params=data["params"],
            status=TaskStatus(data.get("status", "pending")),
            assigned_to=data.get("assigned_to"),
            started_at=data.get("started_at"),
            completed_at=data.get("completed_at"),
            result=data.get("result"),
            error=data.get("error"),
            progress=data.get("progress", 0.0),
        )


@dataclass
class NodeInfo:
    """Information about a compute node"""
    node_id: str
    host: str
    port: int
    cores: int
    memory_mb: int
    status: str = "online"
    current_tasks: List[str] = field(default_factory=list)
    completed_tasks: int = 0
    failed_tasks: int = 0
    last_heartbeat: float = field(default_factory=time.time)
    load: float = 0.0  # CPU load percentage
    capabilities: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "NodeInfo":
        return cls(**data)


class MessageSerializer:
    """Serializes and deserializes messages with optional encryption"""

    def __init__(self, encryption_key: Optional[str] = None):
        self.fernet = None
        if encryption_key:
            # Derive a proper key from the password
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=b"distributed_ctf_salt",  # In production, use random salt
                iterations=100000,
            )
            key = base64.urlsafe_b64encode(kdf.derive(encryption_key.encode()))
            self.fernet = Fernet(key)

    def serialize(self, message: Message) -> bytes:
        """Serialize a message to bytes"""
        data = msgpack.packb(message.to_dict(), use_bin_type=True)
        if self.fernet:
            data = self.fernet.encrypt(data)
        return data

    def deserialize(self, data: bytes) -> Message:
        """Deserialize bytes to a message"""
        if self.fernet:
            data = self.fernet.decrypt(data)
        msg_dict = msgpack.unpackb(data, raw=False)
        return Message.from_dict(msg_dict)

    def serialize_task(self, task: TaskDefinition) -> bytes:
        """Serialize a task definition"""
        data = msgpack.packb(task.to_dict(), use_bin_type=True)
        if self.fernet:
            data = self.fernet.encrypt(data)
        return data

    def deserialize_task(self, data: bytes) -> TaskDefinition:
        """Deserialize a task definition"""
        if self.fernet:
            data = self.fernet.decrypt(data)
        task_dict = msgpack.unpackb(data, raw=False)
        return TaskDefinition.from_dict(task_dict)


# Message factory functions
def create_register_message(node_id: str, node_info: NodeInfo) -> Message:
    return Message(
        msg_type=MessageType.REGISTER,
        sender_id=node_id,
        payload={"node_info": node_info.to_dict()},
    )


def create_heartbeat_message(node_id: str, load: float, current_tasks: List[str]) -> Message:
    return Message(
        msg_type=MessageType.HEARTBEAT,
        sender_id=node_id,
        payload={
            "load": load,
            "current_tasks": current_tasks,
        },
    )


def create_task_submit_message(sender_id: str, task: TaskDefinition) -> Message:
    return Message(
        msg_type=MessageType.TASK_SUBMIT,
        sender_id=sender_id,
        payload={"task": task.to_dict()},
    )


def create_task_assign_message(coordinator_id: str, chunk: TaskChunk, worker_id: str) -> Message:
    return Message(
        msg_type=MessageType.TASK_ASSIGN,
        sender_id=coordinator_id,
        payload={
            "chunk": chunk.to_dict(),
            "worker_id": worker_id,
        },
    )


def create_task_result_message(worker_id: str, chunk_id: str, result: Any) -> Message:
    return Message(
        msg_type=MessageType.TASK_RESULT,
        sender_id=worker_id,
        payload={
            "chunk_id": chunk_id,
            "result": result,
        },
    )


def create_task_progress_message(worker_id: str, chunk_id: str, progress: float, info: str = "") -> Message:
    return Message(
        msg_type=MessageType.TASK_PROGRESS,
        sender_id=worker_id,
        payload={
            "chunk_id": chunk_id,
            "progress": progress,
            "info": info,
        },
    )


def create_error_message(sender_id: str, error: str, context: Dict[str, Any] = None) -> Message:
    return Message(
        msg_type=MessageType.ERROR,
        sender_id=sender_id,
        payload={
            "error": error,
            "context": context or {},
        },
    )
