#!/usr/bin/env python3
"""
Distributed CTF Cracker - Coordinator Node
Manages task distribution, worker coordination, and result aggregation.
"""

import asyncio
import json
import time
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Any, Set, Callable
from pathlib import Path
import logging

import zmq
import zmq.asyncio
from rich.console import Console
from rich.table import Table
from rich.live import Live
from rich.panel import Panel
from rich.progress import Progress, TaskID, SpinnerColumn, TextColumn, BarColumn

from config import DistributedConfig, NetworkConfig
from protocol import (
    Message, MessageType, MessageSerializer,
    TaskDefinition, TaskChunk, TaskType, TaskStatus, NodeInfo,
    create_task_assign_message, create_error_message,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("coordinator")


@dataclass
class WorkerState:
    """Tracks the state of a worker node"""
    node_info: NodeInfo
    assigned_chunks: Set[str] = field(default_factory=set)
    last_heartbeat: float = field(default_factory=time.time)
    failed_count: int = 0
    socket: Optional[Any] = None


class TaskManager:
    """Manages task lifecycle and chunk distribution"""

    def __init__(self, config: DistributedConfig):
        self.config = config
        self.tasks: Dict[str, TaskDefinition] = {}
        self.chunks: Dict[str, TaskChunk] = {}
        self.pending_chunks: List[str] = []
        self.completed_chunks: Dict[str, TaskChunk] = {}
        self.results: Dict[str, List[Any]] = defaultdict(list)

    def add_task(self, task: TaskDefinition) -> List[TaskChunk]:
        """Add a task and generate its chunks"""
        self.tasks[task.task_id] = task
        chunks = self._generate_chunks(task)

        for chunk in chunks:
            self.chunks[chunk.chunk_id] = chunk
            self.pending_chunks.append(chunk.chunk_id)

        return chunks

    def _generate_chunks(self, task: TaskDefinition) -> List[TaskChunk]:
        """Generate work chunks for a task"""
        chunks = []

        if task.chunks:
            # Pre-defined chunks
            for i, chunk_params in enumerate(task.chunks):
                chunk = TaskChunk(
                    chunk_id=f"{task.task_id}_chunk_{i}",
                    task_id=task.task_id,
                    chunk_index=i,
                    params=chunk_params,
                )
                chunks.append(chunk)

        elif task.task_type in [TaskType.RSA_FACTOR_TRIAL, TaskType.HASH_CRACK]:
            # Range-based chunking
            range_start = task.params.get("range_start", 2)
            range_end = task.params.get("range_end", 10**12)
            chunk_size = self.config.task.chunk_size

            i = 0
            current = range_start
            while current < range_end:
                chunk_end = min(current + chunk_size, range_end)
                chunk = TaskChunk(
                    chunk_id=f"{task.task_id}_chunk_{i}",
                    task_id=task.task_id,
                    chunk_index=i,
                    params={
                        **task.params,
                        "range_start": current,
                        "range_end": chunk_end,
                    },
                )
                chunks.append(chunk)
                current = chunk_end
                i += 1

        elif task.task_type == TaskType.RSA_FACTOR_POLLARD_RHO:
            # Multiple parallel attempts with different seeds
            num_attempts = task.params.get("num_attempts", 10)
            for i in range(num_attempts):
                chunk = TaskChunk(
                    chunk_id=f"{task.task_id}_chunk_{i}",
                    task_id=task.task_id,
                    chunk_index=i,
                    params={
                        **task.params,
                        "seed": i * 12345 + 1,
                        "attempt": i,
                    },
                )
                chunks.append(chunk)

        elif task.task_type == TaskType.RSA_FACTOR_ECM:
            # ECM with different curve parameters
            num_curves = task.params.get("num_curves", 100)
            curves_per_chunk = task.params.get("curves_per_chunk", 10)

            for i in range(0, num_curves, curves_per_chunk):
                chunk = TaskChunk(
                    chunk_id=f"{task.task_id}_chunk_{i // curves_per_chunk}",
                    task_id=task.task_id,
                    chunk_index=i // curves_per_chunk,
                    params={
                        **task.params,
                        "curve_start": i,
                        "curve_end": min(i + curves_per_chunk, num_curves),
                    },
                )
                chunks.append(chunk)

        else:
            # Single chunk for non-parallelizable tasks
            chunk = TaskChunk(
                chunk_id=f"{task.task_id}_chunk_0",
                task_id=task.task_id,
                chunk_index=0,
                params=task.params,
            )
            chunks.append(chunk)

        return chunks

    def get_next_chunk(self) -> Optional[TaskChunk]:
        """Get the next pending chunk"""
        while self.pending_chunks:
            chunk_id = self.pending_chunks.pop(0)
            chunk = self.chunks.get(chunk_id)
            if chunk and chunk.status == TaskStatus.PENDING:
                return chunk
        return None

    def assign_chunk(self, chunk_id: str, worker_id: str):
        """Mark a chunk as assigned to a worker"""
        if chunk_id in self.chunks:
            chunk = self.chunks[chunk_id]
            chunk.status = TaskStatus.ASSIGNED
            chunk.assigned_to = worker_id
            chunk.started_at = time.time()

    def complete_chunk(self, chunk_id: str, result: Any):
        """Mark a chunk as completed with result"""
        if chunk_id in self.chunks:
            chunk = self.chunks[chunk_id]
            chunk.status = TaskStatus.COMPLETED
            chunk.completed_at = time.time()
            chunk.result = result
            self.completed_chunks[chunk_id] = chunk
            self.results[chunk.task_id].append(result)

            # Check if this is a "found" result that should stop the task
            if result and isinstance(result, dict) and result.get("found"):
                self._cancel_remaining_chunks(chunk.task_id)

    def fail_chunk(self, chunk_id: str, error: str):
        """Mark a chunk as failed"""
        if chunk_id in self.chunks:
            chunk = self.chunks[chunk_id]
            chunk.status = TaskStatus.FAILED
            chunk.error = error

            # Re-queue for retry
            if chunk.chunk_index < self.config.task.max_retries:
                chunk.status = TaskStatus.PENDING
                chunk.assigned_to = None
                self.pending_chunks.append(chunk_id)

    def _cancel_remaining_chunks(self, task_id: str):
        """Cancel remaining chunks when result found"""
        for chunk_id, chunk in self.chunks.items():
            if chunk.task_id == task_id and chunk.status in [TaskStatus.PENDING, TaskStatus.ASSIGNED]:
                chunk.status = TaskStatus.CANCELLED

        # Remove from pending
        self.pending_chunks = [
            cid for cid in self.pending_chunks
            if self.chunks.get(cid, {}).task_id != task_id
        ]

    def get_task_status(self, task_id: str) -> Dict[str, Any]:
        """Get status summary for a task"""
        task_chunks = [c for c in self.chunks.values() if c.task_id == task_id]
        total = len(task_chunks)
        completed = sum(1 for c in task_chunks if c.status == TaskStatus.COMPLETED)
        failed = sum(1 for c in task_chunks if c.status == TaskStatus.FAILED)
        running = sum(1 for c in task_chunks if c.status in [TaskStatus.ASSIGNED, TaskStatus.RUNNING])

        return {
            "task_id": task_id,
            "total_chunks": total,
            "completed": completed,
            "failed": failed,
            "running": running,
            "pending": total - completed - failed - running,
            "progress": completed / total if total > 0 else 0,
            "results": self.results.get(task_id, []),
        }


class Coordinator:
    """Main coordinator node"""

    def __init__(self, config: DistributedConfig):
        self.config = config
        self.node_id = "coordinator"
        self.console = Console()

        # ZMQ setup
        self.context = zmq.asyncio.Context()
        self.router_socket = None
        self.pub_socket = None

        # State
        self.workers: Dict[str, WorkerState] = {}
        self.task_manager = TaskManager(config)
        self.serializer = MessageSerializer(config.network.encryption_key)

        # Running state
        self.running = False
        self.callbacks: Dict[str, Callable] = {}

    async def start(self):
        """Start the coordinator"""
        self.running = True

        # Create sockets
        self.router_socket = self.context.socket(zmq.ROUTER)
        self.router_socket.bind(f"tcp://{self.config.network.coordinator_host}:{self.config.network.coordinator_port}")

        # Pub socket for broadcasts
        self.pub_socket = self.context.socket(zmq.PUB)
        self.pub_socket.bind(f"tcp://{self.config.network.coordinator_host}:{self.config.network.coordinator_port + 1}")

        logger.info(f"Coordinator started on port {self.config.network.coordinator_port}")

        # Start background tasks
        await asyncio.gather(
            self._message_handler(),
            self._heartbeat_monitor(),
            self._task_distributor(),
        )

    async def stop(self):
        """Stop the coordinator"""
        self.running = False

        if self.router_socket:
            self.router_socket.close()
        if self.pub_socket:
            self.pub_socket.close()

        self.context.term()

    async def _message_handler(self):
        """Handle incoming messages from workers"""
        while self.running:
            try:
                # Receive: [worker_id, empty, message]
                frames = await asyncio.wait_for(
                    self.router_socket.recv_multipart(),
                    timeout=1.0
                )

                if len(frames) >= 2:
                    worker_addr = frames[0]
                    message_data = frames[-1]

                    message = self.serializer.deserialize(message_data)
                    await self._process_message(worker_addr, message)

            except asyncio.TimeoutError:
                continue
            except Exception as e:
                logger.error(f"Message handler error: {e}")

    async def _process_message(self, worker_addr: bytes, message: Message):
        """Process a message from a worker"""
        handler = {
            MessageType.REGISTER: self._handle_register,
            MessageType.UNREGISTER: self._handle_unregister,
            MessageType.HEARTBEAT: self._handle_heartbeat,
            MessageType.TASK_ACCEPT: self._handle_task_accept,
            MessageType.TASK_PROGRESS: self._handle_task_progress,
            MessageType.TASK_RESULT: self._handle_task_result,
            MessageType.TASK_FAILED: self._handle_task_failed,
        }.get(message.msg_type)

        if handler:
            await handler(worker_addr, message)
        else:
            logger.warning(f"Unknown message type: {message.msg_type}")

    async def _handle_register(self, worker_addr: bytes, message: Message):
        """Handle worker registration"""
        node_info = NodeInfo.from_dict(message.payload["node_info"])
        worker_id = message.sender_id

        self.workers[worker_id] = WorkerState(
            node_info=node_info,
            socket=worker_addr,
        )

        logger.info(f"Worker registered: {worker_id} ({node_info.host}:{node_info.port}, {node_info.cores} cores)")

        # Send acknowledgment
        ack = Message(
            msg_type=MessageType.ACK,
            sender_id=self.node_id,
            payload={"registered": True},
        )
        await self._send_to_worker(worker_addr, ack)

    async def _handle_unregister(self, worker_addr: bytes, message: Message):
        """Handle worker unregistration"""
        worker_id = message.sender_id
        if worker_id in self.workers:
            # Re-queue any assigned chunks
            worker = self.workers[worker_id]
            for chunk_id in worker.assigned_chunks:
                self.task_manager.fail_chunk(chunk_id, "Worker disconnected")

            del self.workers[worker_id]
            logger.info(f"Worker unregistered: {worker_id}")

    async def _handle_heartbeat(self, worker_addr: bytes, message: Message):
        """Handle worker heartbeat"""
        worker_id = message.sender_id
        if worker_id in self.workers:
            worker = self.workers[worker_id]
            worker.last_heartbeat = time.time()
            worker.node_info.load = message.payload.get("load", 0)
            worker.socket = worker_addr

            # Send heartbeat acknowledgment
            ack = Message(
                msg_type=MessageType.HEARTBEAT_ACK,
                sender_id=self.node_id,
            )
            await self._send_to_worker(worker_addr, ack)

    async def _handle_task_accept(self, worker_addr: bytes, message: Message):
        """Handle task acceptance from worker"""
        chunk_id = message.payload.get("chunk_id")
        if chunk_id:
            chunk = self.task_manager.chunks.get(chunk_id)
            if chunk:
                chunk.status = TaskStatus.RUNNING
                logger.debug(f"Task accepted: {chunk_id} by {message.sender_id}")

    async def _handle_task_progress(self, worker_addr: bytes, message: Message):
        """Handle task progress update"""
        chunk_id = message.payload.get("chunk_id")
        progress = message.payload.get("progress", 0)
        info = message.payload.get("info", "")

        if chunk_id in self.task_manager.chunks:
            self.task_manager.chunks[chunk_id].progress = progress
            logger.debug(f"Progress {chunk_id}: {progress:.1%} - {info}")

    async def _handle_task_result(self, worker_addr: bytes, message: Message):
        """Handle task completion with result"""
        chunk_id = message.payload.get("chunk_id")
        result = message.payload.get("result")

        if chunk_id:
            self.task_manager.complete_chunk(chunk_id, result)
            logger.info(f"Task completed: {chunk_id}, result: {result}")

            # Remove from worker's assigned chunks
            worker_id = message.sender_id
            if worker_id in self.workers:
                self.workers[worker_id].assigned_chunks.discard(chunk_id)
                self.workers[worker_id].node_info.completed_tasks += 1

            # Call result callback if registered
            if "result" in self.callbacks:
                await self.callbacks["result"](chunk_id, result)

    async def _handle_task_failed(self, worker_addr: bytes, message: Message):
        """Handle task failure"""
        chunk_id = message.payload.get("chunk_id")
        error = message.payload.get("error", "Unknown error")

        if chunk_id:
            self.task_manager.fail_chunk(chunk_id, error)
            logger.warning(f"Task failed: {chunk_id}, error: {error}")

            worker_id = message.sender_id
            if worker_id in self.workers:
                self.workers[worker_id].assigned_chunks.discard(chunk_id)
                self.workers[worker_id].node_info.failed_tasks += 1
                self.workers[worker_id].failed_count += 1

    async def _heartbeat_monitor(self):
        """Monitor worker heartbeats and detect failures"""
        while self.running:
            await asyncio.sleep(self.config.network.heartbeat_interval)

            now = time.time()
            timeout = self.config.network.heartbeat_interval * 3

            dead_workers = []
            for worker_id, worker in self.workers.items():
                if now - worker.last_heartbeat > timeout:
                    dead_workers.append(worker_id)

            for worker_id in dead_workers:
                logger.warning(f"Worker timeout: {worker_id}")
                worker = self.workers[worker_id]

                # Re-queue assigned chunks
                for chunk_id in worker.assigned_chunks:
                    self.task_manager.fail_chunk(chunk_id, "Worker timeout")

                del self.workers[worker_id]

    async def _task_distributor(self):
        """Distribute tasks to available workers"""
        while self.running:
            await asyncio.sleep(0.1)  # Check frequently

            # Find available workers
            for worker_id, worker in list(self.workers.items()):
                # Skip overloaded workers
                if len(worker.assigned_chunks) >= worker.node_info.cores:
                    continue

                # Get next chunk
                chunk = self.task_manager.get_next_chunk()
                if not chunk:
                    break

                # Assign to worker
                self.task_manager.assign_chunk(chunk.chunk_id, worker_id)
                worker.assigned_chunks.add(chunk.chunk_id)

                # Send assignment
                assign_msg = create_task_assign_message(self.node_id, chunk, worker_id)

                if worker.socket:
                    await self._send_to_worker(worker.socket, assign_msg)
                    logger.debug(f"Assigned {chunk.chunk_id} to {worker_id}")

    async def _send_to_worker(self, worker_addr: bytes, message: Message):
        """Send a message to a specific worker"""
        data = self.serializer.serialize(message)
        await self.router_socket.send_multipart([worker_addr, b"", data])

    async def broadcast(self, message: Message):
        """Broadcast a message to all workers"""
        data = self.serializer.serialize(message)
        await self.pub_socket.send(data)

    def submit_task(self, task: TaskDefinition) -> str:
        """Submit a new task for distributed execution"""
        chunks = self.task_manager.add_task(task)
        logger.info(f"Task submitted: {task.task_id} ({len(chunks)} chunks)")
        return task.task_id

    def get_status(self) -> Dict[str, Any]:
        """Get coordinator status"""
        return {
            "workers": {
                wid: {
                    "host": w.node_info.host,
                    "cores": w.node_info.cores,
                    "load": w.node_info.load,
                    "assigned_chunks": len(w.assigned_chunks),
                    "completed": w.node_info.completed_tasks,
                    "failed": w.node_info.failed_tasks,
                }
                for wid, w in self.workers.items()
            },
            "tasks": {
                tid: self.task_manager.get_task_status(tid)
                for tid in self.task_manager.tasks
            },
            "pending_chunks": len(self.task_manager.pending_chunks),
        }

    def display_status(self):
        """Display status in console"""
        status = self.get_status()

        # Workers table
        workers_table = Table(title="Workers")
        workers_table.add_column("ID", style="cyan")
        workers_table.add_column("Host")
        workers_table.add_column("Cores", justify="right")
        workers_table.add_column("Load", justify="right")
        workers_table.add_column("Active", justify="right")
        workers_table.add_column("Done", justify="right")

        for wid, info in status["workers"].items():
            workers_table.add_row(
                wid[:20],
                info["host"],
                str(info["cores"]),
                f"{info['load']:.0%}",
                str(info["assigned_chunks"]),
                str(info["completed"]),
            )

        self.console.print(workers_table)

        # Tasks table
        if status["tasks"]:
            tasks_table = Table(title="Tasks")
            tasks_table.add_column("Task ID", style="cyan")
            tasks_table.add_column("Progress", justify="right")
            tasks_table.add_column("Completed", justify="right")
            tasks_table.add_column("Running", justify="right")
            tasks_table.add_column("Pending", justify="right")

            for tid, info in status["tasks"].items():
                tasks_table.add_row(
                    tid[:30],
                    f"{info['progress']:.1%}",
                    str(info["completed"]),
                    str(info["running"]),
                    str(info["pending"]),
                )

            self.console.print(tasks_table)


async def run_coordinator(config_path: str = None):
    """Run the coordinator node"""
    if config_path:
        config = DistributedConfig.load_from_yaml(Path(config_path))
    else:
        config = DistributedConfig()

    coordinator = Coordinator(config)

    console = Console()
    console.print(Panel.fit(
        "[bold cyan]Distributed CTF Cracker - Coordinator[/bold cyan]\n"
        f"Listening on {config.network.coordinator_host}:{config.network.coordinator_port}",
        title="Starting"
    ))

    try:
        await coordinator.start()
    except KeyboardInterrupt:
        console.print("\n[yellow]Shutting down...[/yellow]")
        await coordinator.stop()


if __name__ == "__main__":
    import sys

    config_path = sys.argv[1] if len(sys.argv) > 1 else None
    asyncio.run(run_coordinator(config_path))
