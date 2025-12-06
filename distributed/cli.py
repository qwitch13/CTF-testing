#!/usr/bin/env python3
"""
Distributed CTF Cracker - Command Line Interface
Main entry point for the distributed system.
"""

import asyncio
import uuid
from pathlib import Path
from typing import Optional

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskID

from config import DistributedConfig, NodeConfig, EXAMPLE_CONFIG
from protocol import TaskDefinition, TaskType
from coordinator import Coordinator, run_coordinator
from worker import Worker, run_worker

console = Console()


@click.group()
def cli():
    """Distributed CTF Cracker - Multi-machine cryptographic attack framework"""
    pass


@cli.command()
@click.option("--config", "-c", help="Configuration file path")
@click.option("--host", "-h", default="0.0.0.0", help="Host to bind to")
@click.option("--port", "-p", default=5555, help="Port to bind to")
def coordinator(config, host, port):
    """Start the coordinator node"""
    console.print(Panel.fit(
        "[bold cyan]Distributed CTF Cracker[/bold cyan]\n"
        "Starting Coordinator Node",
        title="Coordinator"
    ))

    if config:
        cfg = DistributedConfig.load_from_yaml(Path(config))
    else:
        cfg = DistributedConfig()

    cfg.network.coordinator_host = host
    cfg.network.coordinator_port = port

    asyncio.run(run_coordinator_interactive(cfg))


async def run_coordinator_interactive(config: DistributedConfig):
    """Run coordinator with interactive monitoring"""
    coord = Coordinator(config)

    # Start coordinator in background
    coord_task = asyncio.create_task(coord.start())

    # Interactive loop
    try:
        while True:
            await asyncio.sleep(5)
            coord.display_status()
    except KeyboardInterrupt:
        console.print("\n[yellow]Shutting down coordinator...[/yellow]")
        await coord.stop()


@cli.command()
@click.option("--config", "-c", help="Configuration file path")
@click.option("--coordinator", "-C", required=True, help="Coordinator address (host:port)")
@click.option("--id", help="Worker node ID")
@click.option("--cores", type=int, help="Number of cores to use")
def worker(config, coordinator, id, cores):
    """Start a worker node"""
    console.print(Panel.fit(
        "[bold cyan]Distributed CTF Cracker[/bold cyan]\n"
        f"Starting Worker Node\n"
        f"Coordinator: {coordinator}",
        title="Worker"
    ))

    asyncio.run(run_worker(config, id, coordinator))


@cli.command()
@click.option("--coordinator", "-C", required=True, help="Coordinator address (host:port)")
@click.argument("n", type=str)
@click.option("--method", "-m",
              type=click.Choice(["trial", "pollard-rho", "pollard-pm1", "ecm", "fermat", "all"]),
              default="all", help="Factorization method")
@click.option("--timeout", "-t", default=3600, help="Timeout in seconds")
def factor(coordinator, n, method, timeout):
    """Submit RSA factorization task"""
    console.print(Panel.fit(
        f"[bold cyan]RSA Factorization[/bold cyan]\n"
        f"n = {n[:50]}{'...' if len(n) > 50 else ''}\n"
        f"Method: {method}",
        title="Task Submission"
    ))

    asyncio.run(submit_factor_task(coordinator, n, method, timeout))


async def submit_factor_task(coordinator_addr: str, n: str, method: str, timeout: int):
    """Submit factorization task to coordinator"""
    import zmq
    import zmq.asyncio
    from protocol import MessageSerializer, Message, MessageType

    # Parse n
    try:
        n_int = int(n)
    except:
        console.print(f"[red]Invalid number: {n}[/red]")
        return

    # Connect to coordinator
    host, port = coordinator_addr.split(":")
    context = zmq.asyncio.Context()
    socket = context.socket(zmq.DEALER)
    socket.setsockopt_string(zmq.IDENTITY, f"client-{uuid.uuid4().hex[:8]}")
    socket.connect(f"tcp://{host}:{port}")

    serializer = MessageSerializer()

    # Determine task type(s)
    task_types = []
    if method == "all":
        task_types = [
            TaskType.RSA_FACTOR_TRIAL,
            TaskType.RSA_FACTOR_POLLARD_RHO,
            TaskType.RSA_FACTOR_POLLARD_PM1,
        ]
    else:
        type_map = {
            "trial": TaskType.RSA_FACTOR_TRIAL,
            "pollard-rho": TaskType.RSA_FACTOR_POLLARD_RHO,
            "pollard-pm1": TaskType.RSA_FACTOR_POLLARD_PM1,
            "ecm": TaskType.RSA_FACTOR_ECM,
            "fermat": TaskType.RSA_FACTOR_TRIAL,  # Use trial for fermat
        }
        task_types = [type_map.get(method, TaskType.RSA_FACTOR_TRIAL)]

    # Submit tasks
    for task_type in task_types:
        task = TaskDefinition(
            task_id=f"factor-{uuid.uuid4().hex[:8]}",
            task_type=task_type,
            params={
                "n": n_int,
                "task_type": task_type.value,
                "range_start": 2,
                "range_end": min(10**12, int(n_int**0.5)),  # Up to sqrt(n)
            },
            timeout=timeout,
        )

        msg = Message(
            msg_type=MessageType.TASK_SUBMIT,
            sender_id="cli-client",
            payload={"task": task.to_dict()},
        )

        await socket.send_multipart([b"", serializer.serialize(msg)])
        console.print(f"[green]Submitted task: {task.task_id} ({task_type.value})[/green]")

    # Wait for results
    console.print("\n[yellow]Waiting for results... (Press Ctrl+C to stop)[/yellow]")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        console=console
    ) as progress:
        task_progress = progress.add_task("Factoring...", total=100)

        try:
            while True:
                try:
                    frames = await asyncio.wait_for(socket.recv_multipart(), timeout=1.0)
                    if frames:
                        msg = serializer.deserialize(frames[-1])

                        if msg.msg_type == MessageType.TASK_PROGRESS:
                            prog = msg.payload.get("progress", 0) * 100
                            progress.update(task_progress, completed=prog)

                        elif msg.msg_type == MessageType.TASK_RESULT:
                            result = msg.payload.get("result", {})
                            if result.get("found"):
                                progress.update(task_progress, completed=100)
                                console.print(Panel.fit(
                                    f"[bold green]Factor Found![/bold green]\n\n"
                                    f"p = {result['factor']}\n"
                                    f"q = {result['cofactor']}\n\n"
                                    f"Verification: p × q = {result['factor'] * result['cofactor']}",
                                    title="Success"
                                ))
                                break
                except asyncio.TimeoutError:
                    continue

        except KeyboardInterrupt:
            console.print("\n[yellow]Stopped waiting for results[/yellow]")

    socket.close()
    context.term()


@cli.command()
@click.option("--coordinator", "-C", required=True, help="Coordinator address (host:port)")
@click.argument("hash_value")
@click.option("--type", "-t", "hash_type",
              type=click.Choice(["md5", "sha1", "sha256", "sha512"]),
              default="md5", help="Hash type")
@click.option("--wordlist", "-w", help="Wordlist file path")
@click.option("--charset", default="abcdefghijklmnopqrstuvwxyz0123456789",
              help="Character set for brute force")
@click.option("--max-length", default=8, help="Maximum password length")
def crack_hash(coordinator, hash_value, hash_type, wordlist, charset, max_length):
    """Submit hash cracking task"""
    console.print(Panel.fit(
        f"[bold cyan]Hash Cracking[/bold cyan]\n"
        f"Hash: {hash_value}\n"
        f"Type: {hash_type}",
        title="Task Submission"
    ))

    asyncio.run(submit_hash_task(coordinator, hash_value, hash_type, wordlist, charset, max_length))


async def submit_hash_task(coordinator_addr, hash_value, hash_type, wordlist, charset, max_length):
    """Submit hash cracking task"""
    import zmq
    import zmq.asyncio
    from protocol import MessageSerializer, Message, MessageType

    host, port = coordinator_addr.split(":")
    context = zmq.asyncio.Context()
    socket = context.socket(zmq.DEALER)
    socket.setsockopt_string(zmq.IDENTITY, f"client-{uuid.uuid4().hex[:8]}")
    socket.connect(f"tcp://{host}:{port}")

    serializer = MessageSerializer()

    # Calculate range for brute force
    total_combinations = sum(len(charset) ** i for i in range(1, max_length + 1))

    task = TaskDefinition(
        task_id=f"hash-{uuid.uuid4().hex[:8]}",
        task_type=TaskType.HASH_CRACK,
        params={
            "hash_value": hash_value,
            "hash_type": hash_type,
            "mode": "wordlist" if wordlist else "bruteforce",
            "charset": charset,
            "max_length": max_length,
            "range_start": 0,
            "range_end": total_combinations,
            "task_type": TaskType.HASH_CRACK.value,
        },
        timeout=7200,
    )

    msg = Message(
        msg_type=MessageType.TASK_SUBMIT,
        sender_id="cli-client",
        payload={"task": task.to_dict()},
    )

    await socket.send_multipart([b"", serializer.serialize(msg)])
    console.print(f"[green]Submitted task: {task.task_id}[/green]")
    console.print(f"[dim]Total combinations to try: {total_combinations:,}[/dim]")

    # Wait for results (similar to factor task)
    console.print("\n[yellow]Waiting for results...[/yellow]")

    try:
        while True:
            try:
                frames = await asyncio.wait_for(socket.recv_multipart(), timeout=1.0)
                if frames:
                    msg = serializer.deserialize(frames[-1])

                    if msg.msg_type == MessageType.TASK_RESULT:
                        result = msg.payload.get("result", {})
                        if result.get("found"):
                            console.print(Panel.fit(
                                f"[bold green]Password Found![/bold green]\n\n"
                                f"Password: {result['password']}",
                                title="Success"
                            ))
                            break
            except asyncio.TimeoutError:
                continue
    except KeyboardInterrupt:
        pass

    socket.close()
    context.term()


@cli.command()
@click.option("--coordinator", "-C", required=True, help="Coordinator address")
def status(coordinator):
    """View cluster status"""
    asyncio.run(show_status(coordinator))


async def show_status(coordinator_addr):
    """Display cluster status"""
    import zmq
    import zmq.asyncio
    from protocol import MessageSerializer, Message, MessageType

    host, port = coordinator_addr.split(":")
    context = zmq.asyncio.Context()
    socket = context.socket(zmq.DEALER)
    socket.setsockopt_string(zmq.IDENTITY, f"status-{uuid.uuid4().hex[:8]}")
    socket.connect(f"tcp://{host}:{port}")

    serializer = MessageSerializer()

    # Request status
    msg = Message(
        msg_type=MessageType.NODE_STATUS,
        sender_id="cli-client",
    )

    await socket.send_multipart([b"", serializer.serialize(msg)])

    try:
        frames = await asyncio.wait_for(socket.recv_multipart(), timeout=5.0)
        if frames:
            response = serializer.deserialize(frames[-1])
            status_data = response.payload

            # Display workers
            workers_table = Table(title="Workers")
            workers_table.add_column("ID")
            workers_table.add_column("Host")
            workers_table.add_column("Cores")
            workers_table.add_column("Load")
            workers_table.add_column("Tasks")

            for wid, info in status_data.get("workers", {}).items():
                workers_table.add_row(
                    wid[:15],
                    info.get("host", "N/A"),
                    str(info.get("cores", 0)),
                    f"{info.get('load', 0):.0%}",
                    str(info.get("assigned_chunks", 0))
                )

            console.print(workers_table)

    except asyncio.TimeoutError:
        console.print("[red]Timeout waiting for status[/red]")

    socket.close()
    context.term()


@cli.command()
@click.argument("output", type=click.Path())
def init_config(output):
    """Generate example configuration file"""
    with open(output, "w") as f:
        f.write(EXAMPLE_CONFIG)

    console.print(f"[green]Configuration written to {output}[/green]")
    console.print("[dim]Edit the file to add your worker nodes[/dim]")


@cli.command()
@click.option("--config", "-c", required=True, help="Configuration file")
@click.option("--key", "-k", help="SSH key path")
def deploy(config, key):
    """Deploy workers to remote machines via SSH"""
    console.print("[yellow]Deployment functionality requires paramiko/fabric[/yellow]")
    console.print("\nManual deployment steps:")
    console.print("1. Copy the distributed/ folder to each worker")
    console.print("2. Install requirements: pip install -r requirements.txt")
    console.print("3. Start worker: python worker.py --coordinator HOST:PORT")


if __name__ == "__main__":
    cli()
