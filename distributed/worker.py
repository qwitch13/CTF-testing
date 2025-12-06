#!/usr/bin/env python3
"""
Distributed CTF Cracker - Worker Node
Executes assigned tasks and reports results to coordinator.
"""

import asyncio
import multiprocessing
import os
import signal
import time
import uuid
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from typing import Dict, Any, Optional, Callable
from pathlib import Path
import logging
import psutil

import zmq
import zmq.asyncio
from rich.console import Console
from rich.panel import Panel

from config import DistributedConfig, NodeConfig
from protocol import (
    Message, MessageType, MessageSerializer,
    TaskChunk, TaskStatus, NodeInfo, TaskType,
    create_register_message, create_heartbeat_message,
    create_task_result_message, create_task_progress_message,
    create_error_message,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("worker")


class TaskExecutor:
    """Executes task chunks using multiprocessing"""

    def __init__(self, max_workers: int = None):
        self.max_workers = max_workers or multiprocessing.cpu_count()
        self.executor = ProcessPoolExecutor(max_workers=self.max_workers)
        self.running_tasks: Dict[str, asyncio.Future] = {}

    async def execute(
        self,
        chunk: TaskChunk,
        progress_callback: Callable[[str, float, str], None] = None
    ) -> Any:
        """Execute a task chunk"""
        task_type = TaskType(chunk.params.get("task_type", chunk.task_id.split("_")[0]))

        # Get the appropriate execution function
        exec_func = self._get_executor(task_type)
        if not exec_func:
            raise ValueError(f"Unknown task type: {task_type}")

        # Run in process pool
        loop = asyncio.get_event_loop()
        future = loop.run_in_executor(
            self.executor,
            exec_func,
            chunk.params,
        )

        self.running_tasks[chunk.chunk_id] = future

        try:
            result = await future
            return result
        finally:
            self.running_tasks.pop(chunk.chunk_id, None)

    def _get_executor(self, task_type: TaskType) -> Optional[Callable]:
        """Get execution function for task type"""
        from tasks import (
            trial_division_chunk,
            pollard_rho_chunk,
            pollard_pm1_chunk,
            ecm_chunk,
            quadratic_sieve_chunk,
            hash_crack_chunk,
            discrete_log_chunk,
        )

        executors = {
            TaskType.RSA_FACTOR_TRIAL: trial_division_chunk,
            TaskType.RSA_FACTOR_POLLARD_RHO: pollard_rho_chunk,
            TaskType.RSA_FACTOR_POLLARD_PM1: pollard_pm1_chunk,
            TaskType.RSA_FACTOR_ECM: ecm_chunk,
            TaskType.RSA_FACTOR_QUADRATIC_SIEVE: quadratic_sieve_chunk,
            TaskType.HASH_CRACK: hash_crack_chunk,
            TaskType.DISCRETE_LOG: discrete_log_chunk,
        }
        return executors.get(task_type)

    def cancel(self, chunk_id: str):
        """Cancel a running task"""
        if chunk_id in self.running_tasks:
            self.running_tasks[chunk_id].cancel()

    def shutdown(self):
        """Shutdown the executor"""
        self.executor.shutdown(wait=False)


class Worker:
    """Worker node that executes tasks"""

    def __init__(self, config: DistributedConfig, node_config: NodeConfig = None):
        self.config = config
        self.node_config = node_config or NodeConfig(
            node_id=f"worker-{uuid.uuid4().hex[:8]}",
            host="0.0.0.0",
            port=5560,
        )
        self.node_id = self.node_config.node_id
        self.console = Console()

        # ZMQ setup
        self.context = zmq.asyncio.Context()
        self.dealer_socket = None
        self.sub_socket = None

        # Task execution
        cores = self.node_config.cores or multiprocessing.cpu_count()
        self.executor = TaskExecutor(max_workers=cores)
        self.current_chunks: Dict[str, TaskChunk] = {}

        # Serialization
        self.serializer = MessageSerializer(config.network.encryption_key)

        # State
        self.running = False
        self.connected = False

    def _get_node_info(self) -> NodeInfo:
        """Get current node information"""
        return NodeInfo(
            node_id=self.node_id,
            host=self.node_config.host,
            port=self.node_config.port,
            cores=self.node_config.cores or multiprocessing.cpu_count(),
            memory_mb=psutil.virtual_memory().total // (1024 * 1024),
            status="online",
            current_tasks=list(self.current_chunks.keys()),
            load=psutil.cpu_percent() / 100.0,
            capabilities=["rsa_factor", "hash_crack", "discrete_log"],
        )

    async def start(self):
        """Start the worker"""
        self.running = True

        # Connect to coordinator
        coordinator_addr = f"tcp://{self.config.network.coordinator_host}:{self.config.network.coordinator_port}"

        self.dealer_socket = self.context.socket(zmq.DEALER)
        self.dealer_socket.setsockopt_string(zmq.IDENTITY, self.node_id)
        self.dealer_socket.connect(coordinator_addr)

        # Subscribe to broadcasts
        self.sub_socket = self.context.socket(zmq.SUB)
        self.sub_socket.connect(f"tcp://{self.config.network.coordinator_host}:{self.config.network.coordinator_port + 1}")
        self.sub_socket.setsockopt(zmq.SUBSCRIBE, b"")

        logger.info(f"Worker {self.node_id} connecting to {coordinator_addr}")

        # Register with coordinator
        await self._register()

        # Start background tasks
        await asyncio.gather(
            self._message_handler(),
            self._broadcast_handler(),
            self._heartbeat_sender(),
        )

    async def stop(self):
        """Stop the worker"""
        self.running = False

        # Unregister
        await self._unregister()

        # Cancel running tasks
        for chunk_id in list(self.current_chunks.keys()):
            self.executor.cancel(chunk_id)

        self.executor.shutdown()

        if self.dealer_socket:
            self.dealer_socket.close()
        if self.sub_socket:
            self.sub_socket.close()

        self.context.term()

    async def _register(self):
        """Register with coordinator"""
        node_info = self._get_node_info()
        msg = create_register_message(self.node_id, node_info)
        await self._send(msg)
        logger.info(f"Registration sent to coordinator")

    async def _unregister(self):
        """Unregister from coordinator"""
        msg = Message(
            msg_type=MessageType.UNREGISTER,
            sender_id=self.node_id,
        )
        await self._send(msg)

    async def _send(self, message: Message):
        """Send message to coordinator"""
        data = self.serializer.serialize(message)
        await self.dealer_socket.send_multipart([b"", data])

    async def _message_handler(self):
        """Handle messages from coordinator"""
        while self.running:
            try:
                frames = await asyncio.wait_for(
                    self.dealer_socket.recv_multipart(),
                    timeout=1.0
                )

                if frames:
                    message_data = frames[-1]
                    message = self.serializer.deserialize(message_data)
                    await self._process_message(message)

            except asyncio.TimeoutError:
                continue
            except Exception as e:
                logger.error(f"Message handler error: {e}")

    async def _process_message(self, message: Message):
        """Process a message from coordinator"""
        if message.msg_type == MessageType.ACK:
            self.connected = True
            logger.info("Connected to coordinator")

        elif message.msg_type == MessageType.HEARTBEAT_ACK:
            pass  # Connection confirmed

        elif message.msg_type == MessageType.TASK_ASSIGN:
            await self._handle_task_assign(message)

        elif message.msg_type == MessageType.TASK_CANCEL:
            await self._handle_task_cancel(message)

        elif message.msg_type == MessageType.ERROR:
            logger.error(f"Coordinator error: {message.payload.get('error')}")

    async def _handle_task_assign(self, message: Message):
        """Handle task assignment"""
        chunk_data = message.payload.get("chunk")
        if not chunk_data:
            return

        chunk = TaskChunk.from_dict(chunk_data)
        logger.info(f"Received task: {chunk.chunk_id}")

        # Accept the task
        accept_msg = Message(
            msg_type=MessageType.TASK_ACCEPT,
            sender_id=self.node_id,
            payload={"chunk_id": chunk.chunk_id},
        )
        await self._send(accept_msg)

        # Execute the task
        self.current_chunks[chunk.chunk_id] = chunk
        asyncio.create_task(self._execute_chunk(chunk))

    async def _handle_task_cancel(self, message: Message):
        """Handle task cancellation"""
        chunk_id = message.payload.get("chunk_id")
        if chunk_id and chunk_id in self.current_chunks:
            self.executor.cancel(chunk_id)
            del self.current_chunks[chunk_id]
            logger.info(f"Task cancelled: {chunk_id}")

    async def _execute_chunk(self, chunk: TaskChunk):
        """Execute a task chunk"""
        try:
            logger.info(f"Executing task: {chunk.chunk_id}")

            # Progress callback
            async def report_progress(progress: float, info: str = ""):
                msg = create_task_progress_message(
                    self.node_id, chunk.chunk_id, progress, info
                )
                await self._send(msg)

            # Execute
            result = await self.executor.execute(chunk, report_progress)

            # Report result
            result_msg = create_task_result_message(
                self.node_id, chunk.chunk_id, result
            )
            await self._send(result_msg)

            logger.info(f"Task completed: {chunk.chunk_id}, result: {result}")

        except Exception as e:
            logger.error(f"Task failed: {chunk.chunk_id}, error: {e}")

            # Report failure
            fail_msg = Message(
                msg_type=MessageType.TASK_FAILED,
                sender_id=self.node_id,
                payload={
                    "chunk_id": chunk.chunk_id,
                    "error": str(e),
                },
            )
            await self._send(fail_msg)

        finally:
            self.current_chunks.pop(chunk.chunk_id, None)

    async def _broadcast_handler(self):
        """Handle broadcast messages"""
        while self.running:
            try:
                data = await asyncio.wait_for(
                    self.sub_socket.recv(),
                    timeout=1.0
                )
                message = self.serializer.deserialize(data)
                await self._process_broadcast(message)

            except asyncio.TimeoutError:
                continue
            except Exception as e:
                logger.error(f"Broadcast handler error: {e}")

    async def _process_broadcast(self, message: Message):
        """Process a broadcast message"""
        if message.msg_type == MessageType.BROADCAST:
            logger.info(f"Broadcast: {message.payload}")

    async def _heartbeat_sender(self):
        """Send periodic heartbeats"""
        while self.running:
            await asyncio.sleep(self.config.network.heartbeat_interval)

            load = psutil.cpu_percent() / 100.0
            current_tasks = list(self.current_chunks.keys())

            heartbeat = create_heartbeat_message(self.node_id, load, current_tasks)
            await self._send(heartbeat)


async def run_worker(config_path: str = None, node_id: str = None, coordinator: str = None):
    """Run a worker node"""
    if config_path:
        config = DistributedConfig.load_from_yaml(Path(config_path))
    else:
        config = DistributedConfig()

    # Override coordinator from command line
    if coordinator:
        host, port = coordinator.split(":")
        config.network.coordinator_host = host
        config.network.coordinator_port = int(port)

    # Create node config
    node_config = NodeConfig(
        node_id=node_id or f"worker-{uuid.uuid4().hex[:8]}",
        host="0.0.0.0",
        port=5560,
        cores=multiprocessing.cpu_count(),
    )

    worker = Worker(config, node_config)

    console = Console()
    console.print(Panel.fit(
        f"[bold cyan]Distributed CTF Cracker - Worker[/bold cyan]\n"
        f"Node ID: {worker.node_id}\n"
        f"Cores: {node_config.cores}\n"
        f"Coordinator: {config.network.coordinator_host}:{config.network.coordinator_port}",
        title="Starting"
    ))

    # Handle shutdown
    def signal_handler(sig, frame):
        console.print("\n[yellow]Shutting down...[/yellow]")
        asyncio.create_task(worker.stop())

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    try:
        await worker.start()
    except KeyboardInterrupt:
        await worker.stop()


if __name__ == "__main__":
    import sys
    import argparse

    parser = argparse.ArgumentParser(description="Distributed CTF Worker")
    parser.add_argument("--config", "-c", help="Config file path")
    parser.add_argument("--id", help="Worker node ID")
    parser.add_argument("--coordinator", help="Coordinator address (host:port)")

    args = parser.parse_args()

    asyncio.run(run_worker(args.config, args.id, args.coordinator))
