"""
Distributed CTF Cracker - Configuration
"""

import os
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any
from pathlib import Path
import yaml
from dotenv import load_dotenv

load_dotenv()


@dataclass
class NodeConfig:
    """Configuration for a single node"""
    node_id: str
    host: str
    port: int = 5555
    ssh_port: int = 22
    ssh_user: str = "root"
    ssh_key_path: Optional[str] = None
    cores: int = 0  # 0 = auto-detect
    memory_limit_mb: int = 0  # 0 = no limit
    role: str = "worker"  # worker, coordinator


@dataclass
class NetworkConfig:
    """Network configuration"""
    coordinator_host: str = "0.0.0.0"
    coordinator_port: int = 5555
    worker_port_range: tuple = (5560, 5600)
    heartbeat_interval: int = 5  # seconds
    task_timeout: int = 3600  # 1 hour default
    encryption_key: Optional[str] = None
    use_tls: bool = True


@dataclass
class TaskConfig:
    """Task execution configuration"""
    max_retries: int = 3
    chunk_size: int = 1000000  # For range-based tasks
    checkpoint_interval: int = 60  # Save progress every N seconds
    result_aggregation_timeout: int = 30


@dataclass
class DistributedConfig:
    """Main configuration"""
    network: NetworkConfig = field(default_factory=NetworkConfig)
    task: TaskConfig = field(default_factory=TaskConfig)
    nodes: List[NodeConfig] = field(default_factory=list)
    log_dir: Path = field(default_factory=lambda: Path("logs"))
    checkpoint_dir: Path = field(default_factory=lambda: Path("checkpoints"))

    @classmethod
    def load_from_yaml(cls, path: Path) -> "DistributedConfig":
        """Load configuration from YAML file"""
        if not path.exists():
            return cls()

        with open(path) as f:
            data = yaml.safe_load(f)

        config = cls()

        if "network" in data:
            config.network = NetworkConfig(**data["network"])

        if "task" in data:
            config.task = TaskConfig(**data["task"])

        if "nodes" in data:
            config.nodes = [NodeConfig(**node) for node in data["nodes"]]

        if "log_dir" in data:
            config.log_dir = Path(data["log_dir"])

        if "checkpoint_dir" in data:
            config.checkpoint_dir = Path(data["checkpoint_dir"])

        return config

    def save_to_yaml(self, path: Path):
        """Save configuration to YAML"""
        data = {
            "network": {
                "coordinator_host": self.network.coordinator_host,
                "coordinator_port": self.network.coordinator_port,
                "heartbeat_interval": self.network.heartbeat_interval,
                "task_timeout": self.network.task_timeout,
                "use_tls": self.network.use_tls,
            },
            "task": {
                "max_retries": self.task.max_retries,
                "chunk_size": self.task.chunk_size,
                "checkpoint_interval": self.task.checkpoint_interval,
            },
            "nodes": [
                {
                    "node_id": n.node_id,
                    "host": n.host,
                    "port": n.port,
                    "ssh_user": n.ssh_user,
                    "cores": n.cores,
                    "role": n.role,
                }
                for n in self.nodes
            ],
            "log_dir": str(self.log_dir),
            "checkpoint_dir": str(self.checkpoint_dir),
        }

        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            yaml.dump(data, f, default_flow_style=False)


# Example configuration
EXAMPLE_CONFIG = """
# Distributed CTF Cracker Configuration

network:
  coordinator_host: "192.168.1.100"
  coordinator_port: 5555
  heartbeat_interval: 5
  task_timeout: 3600
  use_tls: true

task:
  max_retries: 3
  chunk_size: 1000000
  checkpoint_interval: 60

nodes:
  - node_id: "coordinator"
    host: "192.168.1.100"
    port: 5555
    ssh_user: "root"
    cores: 8
    role: "coordinator"

  - node_id: "worker-1"
    host: "192.168.1.101"
    port: 5560
    ssh_user: "root"
    cores: 16
    role: "worker"

  - node_id: "worker-2"
    host: "192.168.1.102"
    port: 5560
    ssh_user: "root"
    cores: 16
    role: "worker"

log_dir: "logs"
checkpoint_dir: "checkpoints"
"""
