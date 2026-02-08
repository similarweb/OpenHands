"""Kubernetes Sandbox Service for V1 App Server.

This module provides a Kubernetes-based implementation of the SandboxService
interface, allowing sandboxes to run as Kubernetes pods with proper ingress
for external browser access.
"""

import asyncio
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from typing import AsyncGenerator

import base62
import httpx
from fastapi import Request
from kubernetes import client, config
from kubernetes.client.exceptions import ApiException
from kubernetes.client.models import (
    V1Container,
    V1ContainerPort,
    V1EnvVar,
    V1HTTPIngressPath,
    V1HTTPIngressRuleValue,
    V1Ingress,
    V1IngressBackend,
    V1IngressRule,
    V1IngressServiceBackend,
    V1IngressSpec,
    V1IngressTLS,
    V1ObjectMeta,
    V1PersistentVolumeClaim,
    V1PersistentVolumeClaimSpec,
    V1PersistentVolumeClaimVolumeSource,
    V1Pod,
    V1PodSpec,
    V1ResourceRequirements,
    V1SecurityContext,
    V1Service,
    V1ServiceBackendPort,
    V1ServicePort,
    V1ServiceSpec,
    V1Volume,
    V1VolumeMount,
)
from pydantic import Field

from openhands.app_server.errors import SandboxError
from openhands.app_server.sandbox.sandbox_models import (
    AGENT_SERVER,
    VSCODE,
    WORKER_1,
    WORKER_2,
    ExposedUrl,
    SandboxInfo,
    SandboxPage,
    SandboxStatus,
)
from openhands.app_server.sandbox.sandbox_service import (
    ALLOW_CORS_ORIGINS_VARIABLE,
    SESSION_API_KEY_VARIABLE,
    WEBHOOK_CALLBACK_VARIABLE,
    SandboxService,
    SandboxServiceInjector,
)
from openhands.app_server.sandbox.sandbox_spec_models import SandboxSpecInfo
from openhands.app_server.sandbox.sandbox_spec_service import (
    SandboxSpecService,
    SandboxSpecServiceInjector,
    get_agent_server_env,
    get_agent_server_image,
)
from openhands.app_server.sandbox.preset_sandbox_spec_service import (
    PresetSandboxSpecService,
)
from openhands.app_server.services.injector import InjectorState

_logger = logging.getLogger(__name__)

# Port constants - these match the standard OpenHands container ports
AGENT_SERVER_PORT = 8000
VSCODE_PORT = 8001
WORKER_1_PORT = 8011
WORKER_2_PORT = 8012

# Kubernetes resource naming constants
POD_NAME_PREFIX = 'oh-sandbox-'
POD_LABEL = 'openhands-sandbox'

# Container port constants (alias for clarity)
CONTAINER_PORT = AGENT_SERVER_PORT
VSCODE_CONTAINER_PORT = VSCODE_PORT
WORKER_1_CONTAINER_PORT = WORKER_1_PORT
WORKER_2_CONTAINER_PORT = WORKER_2_PORT


@lru_cache(maxsize=1)
def _init_kubernetes_client() -> tuple[client.CoreV1Api, client.NetworkingV1Api]:
    """Initialize the Kubernetes client.

    Tries in-cluster config first, falls back to kubeconfig.
    """
    try:
        config.load_incluster_config()
    except config.ConfigException:
        try:
            config.load_kube_config()
        except config.ConfigException as e:
            _logger.error(
                'Failed to initialize Kubernetes client. '
                'Make sure you have kubectl configured correctly or are running in a Kubernetes cluster.'
            )
            raise e
    return client.CoreV1Api(), client.NetworkingV1Api()


def _get_pod_name(sandbox_id: str) -> str:
    """Get the pod name for a sandbox."""
    return f'{POD_NAME_PREFIX}{sandbox_id}'


def _get_service_name(sandbox_id: str) -> str:
    """Get the service name for a sandbox."""
    return f'{POD_NAME_PREFIX}{sandbox_id}-svc'


def _get_ingress_name(sandbox_id: str) -> str:
    """Get the ingress name for a sandbox (deprecated - use specific ingress name functions)."""
    return f'{POD_NAME_PREFIX}{sandbox_id}-ingress'


def _get_vscode_ingress_name(sandbox_id: str) -> str:
    """Get the ingress name for VSCode service."""
    return f'{POD_NAME_PREFIX}{sandbox_id}-vscode-ingress'


def _get_worker1_ingress_name(sandbox_id: str) -> str:
    """Get the ingress name for worker1 service."""
    return f'{POD_NAME_PREFIX}{sandbox_id}-worker1-ingress'


def _get_worker2_ingress_name(sandbox_id: str) -> str:
    """Get the ingress name for worker2 service."""
    return f'{POD_NAME_PREFIX}{sandbox_id}-worker2-ingress'


def _get_agent_ingress_name(sandbox_id: str) -> str:
    """Get the ingress name for agent server service."""
    return f'{POD_NAME_PREFIX}{sandbox_id}-agent-ingress'


def _get_pvc_name(sandbox_id: str) -> str:
    """Get the PVC name for a sandbox."""
    return f'{POD_NAME_PREFIX}{sandbox_id}-pvc'


@dataclass
class KubernetesSandboxService(SandboxService):
    """Sandbox service that creates sandboxes as Kubernetes pods.

    This service creates pods with associated services and ingress resources
    to allow external browser access to sandbox agent servers.
    """

    sandbox_spec_service: SandboxSpecService
    k8s_client: client.CoreV1Api
    k8s_networking_client: client.NetworkingV1Api
    httpx_client: httpx.AsyncClient
    namespace: str
    ingress_domain: str
    ingress_class: str | None
    ingress_tls_secret: str | None
    ingress_port: int | None  # Port to include in external URLs (e.g., 8080 for local dev)
    pvc_storage_class: str
    pvc_storage_size: str
    resource_cpu_request: str
    resource_memory_request: str
    resource_memory_limit: str
    image_pull_secret: str | None
    max_num_sandboxes: int
    web_url: str | None = None
    internal_app_url: str | None = None  # Internal K8s service URL for sandbox-to-app communication
    privileged: bool = False
    health_check_path: str = '/health'
    startup_grace_seconds: int = 60

    def _k8s_status_to_sandbox_status(self, phase: str) -> SandboxStatus:
        """Convert Kubernetes pod phase to SandboxStatus."""
        status_mapping = {
            'Running': SandboxStatus.RUNNING,
            'Pending': SandboxStatus.STARTING,
            'Succeeded': SandboxStatus.PAUSED,
            'Failed': SandboxStatus.ERROR,
            'Unknown': SandboxStatus.ERROR,
        }
        return status_mapping.get(phase, SandboxStatus.ERROR)

    def _build_ingress_host(self, sandbox_id: str) -> str:
        """Build the ingress hostname for a sandbox."""
        return f'{sandbox_id}.{self.ingress_domain}'

    def _build_vscode_ingress_host(self, sandbox_id: str) -> str:
        """Build the ingress hostname for VSCode (separate host to avoid path conflicts)."""
        return f'vscode-{sandbox_id}.{self.ingress_domain}'

    def _build_internal_service_url(self, sandbox_id: str) -> str:
        """Build the internal Kubernetes service URL for server-to-server communication."""
        service_name = _get_service_name(sandbox_id)
        # Use the Kubernetes internal DNS for service discovery
        return f'http://{service_name}.{self.namespace}.svc.cluster.local:{CONTAINER_PORT}'

    def _build_exposed_urls(
        self, sandbox_id: str, session_api_key: str
    ) -> list[ExposedUrl]:
        """Build the list of exposed URLs for a sandbox.

        Note: These URLs are for external/frontend access via ingress.
        Server-to-server communication uses internal K8s service URLs.
        """
        ingress_host = self._build_ingress_host(sandbox_id)
        vscode_host = self._build_vscode_ingress_host(sandbox_id)
        # Use HTTPS if TLS secret is configured on the ingress, or if the
        # external web_url uses HTTPS (e.g., TLS terminates at an ALB/load balancer)
        use_https = self.ingress_tls_secret or (
            self.web_url and self.web_url.startswith('https://')
        )
        protocol = 'https' if use_https else 'http'
        # Include port in URL if configured (e.g., for local dev with port forwarding)
        port_suffix = f':{self.ingress_port}' if self.ingress_port else ''
        base_url = f'{protocol}://{ingress_host}{port_suffix}'
        vscode_url = f'{protocol}://{vscode_host}{port_suffix}'

        exposed_urls = [
            ExposedUrl(
                name=AGENT_SERVER,
                url=base_url,  # External ingress URL for frontend access
                port=AGENT_SERVER_PORT,
            ),
            ExposedUrl(
                name=VSCODE,
                url=f'{vscode_url}/?tkn={session_api_key}&folder=/workspace',
                port=VSCODE_PORT,
            ),
            ExposedUrl(
                name=WORKER_1,
                url=f'{base_url}/worker1',
                port=WORKER_1_PORT,
            ),
            ExposedUrl(
                name=WORKER_2,
                url=f'{base_url}/worker2',
                port=WORKER_2_PORT,
            ),
        ]
        return exposed_urls

    async def _check_agent_server_alive(
        self, sandbox: SandboxInfo, httpx_client: httpx.AsyncClient
    ) -> bool:
        """Check if the agent server is responding to health checks.

        Override base class to use internal Kubernetes service URL for health checks,
        since the external ingress URL may not be resolvable from within the cluster.
        """
        try:
            # Extract sandbox_id from sandbox.id (pod name)
            sandbox_id = sandbox.id
            if sandbox_id.startswith(POD_NAME_PREFIX):
                sandbox_id = sandbox_id[len(POD_NAME_PREFIX):]

            # Use internal service URL for health check
            internal_url = self._build_internal_service_url(sandbox_id)
            url = f'{internal_url.rstrip("/")}/alive'
            response = await httpx_client.get(url, timeout=5.0)
            return response.is_success
        except Exception:
            return False

    def get_internal_agent_server_url(self, sandbox: SandboxInfo) -> str:
        """Get internal Kubernetes service URL for backend-to-sandbox communication.

        Override base class to return the internal K8s service DNS URL which is
        reachable from within the cluster, instead of the external ingress URL.
        """
        # Extract sandbox_id from sandbox.id (pod name)
        sandbox_id = sandbox.id
        if sandbox_id.startswith(POD_NAME_PREFIX):
            sandbox_id = sandbox_id[len(POD_NAME_PREFIX):]

        return self._build_internal_service_url(sandbox_id)

    async def _run_in_executor(self, func, *args, **kwargs):
        """Run a synchronous function in an executor."""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, lambda: func(*args, **kwargs))

    def _get_pod_env_vars(self, pod) -> dict[str, str | None]:
        """Extract environment variables from a pod."""
        env_vars = {}
        if pod.spec and pod.spec.containers:
            for container in pod.spec.containers:
                if container.env:
                    for env in container.env:
                        env_vars[env.name] = env.value
        return env_vars

    async def _pod_to_sandbox_info(self, pod) -> SandboxInfo:
        """Convert a Kubernetes pod to SandboxInfo."""
        # Extract sandbox_id from pod name
        sandbox_id = pod.metadata.name
        if sandbox_id.startswith(POD_NAME_PREFIX):
            sandbox_id = sandbox_id[len(POD_NAME_PREFIX):]

        # Get status
        status = self._k8s_status_to_sandbox_status(pod.status.phase)

        # Get environment variables
        env_vars = self._get_pod_env_vars(pod)
        session_api_key = env_vars.get(SESSION_API_KEY_VARIABLE)

        # Get creation time
        created_at = pod.metadata.creation_timestamp
        if created_at is None:
            created_at = datetime.now(timezone.utc)

        # Build exposed URLs only if running
        exposed_urls = None
        if status == SandboxStatus.RUNNING and session_api_key:
            exposed_urls = self._build_exposed_urls(sandbox_id, session_api_key)

        # Get sandbox spec ID from annotations (not labels, since image names have invalid chars)
        annotations = pod.metadata.annotations or {}
        sandbox_spec_id = annotations.get('sandbox-spec', '')
        if not sandbox_spec_id and pod.spec.containers:
            sandbox_spec_id = pod.spec.containers[0].image

        return SandboxInfo(
            id=pod.metadata.name,
            created_by_user_id=pod.metadata.labels.get('user-id'),
            sandbox_spec_id=sandbox_spec_id,
            status=status,
            session_api_key=session_api_key,
            exposed_urls=exposed_urls,
            created_at=created_at,
        )

    async def search_sandboxes(
        self,
        page_id: str | None = None,
        limit: int = 100,
    ) -> SandboxPage:
        """Search for sandboxes (pods with our label)."""
        try:
            pods = await self._run_in_executor(
                self.k8s_client.list_namespaced_pod,
                namespace=self.namespace,
                label_selector=f'app={POD_LABEL}',
            )

            sandboxes = []
            for pod in pods.items:
                sandbox_info = await self._pod_to_sandbox_info(pod)
                sandboxes.append(sandbox_info)

            # Sort by creation time (newest first)
            sandboxes.sort(key=lambda x: x.created_at, reverse=True)

            # Apply pagination
            start_idx = 0
            if page_id:
                for i, s in enumerate(sandboxes):
                    if s.id == page_id:
                        start_idx = i + 1
                        break

            sandboxes = sandboxes[start_idx : start_idx + limit]

            next_page_id = sandboxes[-1].id if len(sandboxes) == limit else None

            return SandboxPage(items=sandboxes, next_page_id=next_page_id)

        except ApiException as e:
            _logger.error(f'Error listing pods: {e}')
            raise SandboxError(f'Failed to list sandboxes: {e}')

    async def get_sandbox(self, sandbox_id: str) -> SandboxInfo | None:
        """Get a single sandbox by ID."""
        pod_name = _get_pod_name(sandbox_id) if not sandbox_id.startswith(POD_NAME_PREFIX) else sandbox_id
        try:
            pod = await self._run_in_executor(
                self.k8s_client.read_namespaced_pod,
                name=pod_name,
                namespace=self.namespace,
            )
            return await self._pod_to_sandbox_info(pod)
        except ApiException as e:
            if e.status == 404:
                return None
            _logger.error(f'Error getting pod {pod_name}: {e}')
            raise SandboxError(f'Failed to get sandbox: {e}')

    async def get_sandbox_by_session_api_key(
        self, session_api_key: str
    ) -> SandboxInfo | None:
        """Get a sandbox by its session API key."""
        try:
            pods = await self._run_in_executor(
                self.k8s_client.list_namespaced_pod,
                namespace=self.namespace,
                label_selector=f'app={POD_LABEL}',
            )

            for pod in pods.items:
                env_vars = self._get_pod_env_vars(pod)
                if env_vars.get(SESSION_API_KEY_VARIABLE) == session_api_key:
                    return await self._pod_to_sandbox_info(pod)

            return None
        except ApiException as e:
            _logger.error(f'Error searching pods by session API key: {e}')
            return None

    def _create_pvc_manifest(self, sandbox_id: str) -> V1PersistentVolumeClaim:
        """Create a PVC manifest for workspace storage."""
        return V1PersistentVolumeClaim(
            api_version='v1',
            kind='PersistentVolumeClaim',
            metadata=V1ObjectMeta(
                name=_get_pvc_name(sandbox_id),
                namespace=self.namespace,
                labels={'app': POD_LABEL, 'sandbox-id': sandbox_id},
            ),
            spec=V1PersistentVolumeClaimSpec(
                access_modes=['ReadWriteOnce'],
                resources=client.V1ResourceRequirements(
                    requests={'storage': self.pvc_storage_size}
                ),
                storage_class_name=self.pvc_storage_class if self.pvc_storage_class else None,
            ),
        )

    def _create_pod_manifest(
        self,
        sandbox_id: str,
        image: str,
        session_api_key: str,
        sandbox_spec_id: str,
        working_dir: str = '/workspace',
        env_vars: dict[str, str] | None = None,
    ) -> V1Pod:
        """Create a pod manifest for the sandbox."""
        environment = [
            V1EnvVar(name='port', value=str(CONTAINER_PORT)),
            V1EnvVar(name='PYTHONUNBUFFERED', value='1'),
            V1EnvVar(name=SESSION_API_KEY_VARIABLE, value=session_api_key),
            V1EnvVar(name='VSCODE_PORT', value=str(VSCODE_CONTAINER_PORT)),
            V1EnvVar(name=WORKER_1, value=str(WORKER_1_CONTAINER_PORT)),
            V1EnvVar(name=WORKER_2, value=str(WORKER_2_CONTAINER_PORT)),
        ]

        # Add webhook callback URL - use internal_app_url for K8s internal communication
        # or fall back to web_url
        webhook_base_url = self.internal_app_url or self.web_url
        if webhook_base_url:
            environment.append(
                V1EnvVar(name=WEBHOOK_CALLBACK_VARIABLE, value=f'{webhook_base_url}/api/v1/webhooks')
            )

        # CORS origins should always use the external web_url (for browser access)
        if self.web_url:
            environment.append(
                V1EnvVar(name=ALLOW_CORS_ORIGINS_VARIABLE, value=self.web_url)
            )

        # Add custom environment variables
        if env_vars:
            for key, value in env_vars.items():
                environment.append(V1EnvVar(name=key, value=value))

        # Volume mounts
        volume_mounts = [
            V1VolumeMount(
                name='workspace-volume',
                mount_path=working_dir,
            ),
        ]

        volumes = [
            V1Volume(
                name='workspace-volume',
                persistent_volume_claim=V1PersistentVolumeClaimVolumeSource(
                    claim_name=_get_pvc_name(sandbox_id)
                ),
            )
        ]

        # Container ports
        container_ports = [
            V1ContainerPort(container_port=CONTAINER_PORT, name='http'),
            V1ContainerPort(container_port=VSCODE_CONTAINER_PORT, name='vscode'),
            V1ContainerPort(container_port=WORKER_1_CONTAINER_PORT, name='worker1'),
            V1ContainerPort(container_port=WORKER_2_CONTAINER_PORT, name='worker2'),
        ]

        # Readiness probe
        readiness_probe = client.V1Probe(
            http_get=client.V1HTTPGetAction(
                path='/alive',
                port=CONTAINER_PORT,
            ),
            initial_delay_seconds=5,
            period_seconds=10,
            timeout_seconds=5,
            success_threshold=1,
            failure_threshold=3,
        )

        # Resources
        resources = V1ResourceRequirements(
            limits={'memory': self.resource_memory_limit},
            requests={
                'cpu': self.resource_cpu_request,
                'memory': self.resource_memory_request,
            },
        )

        # Security context
        security_context = V1SecurityContext(privileged=self.privileged)

        # Container
        container = V1Container(
            name='sandbox',
            image=image,
            env=environment,
            ports=container_ports,
            volume_mounts=volume_mounts,
            working_dir=working_dir,
            resources=resources,
            readiness_probe=readiness_probe,
            security_context=security_context,
        )

        # Image pull secrets
        image_pull_secrets = None
        if self.image_pull_secret:
            image_pull_secrets = [
                client.V1LocalObjectReference(name=self.image_pull_secret)
            ]

        # Pod
        return V1Pod(
            metadata=V1ObjectMeta(
                name=_get_pod_name(sandbox_id),
                namespace=self.namespace,
                labels={
                    'app': POD_LABEL,
                    'sandbox-id': sandbox_id,
                },
                # Use annotation for sandbox-spec since image names contain invalid label chars
                annotations={
                    'sandbox-spec': sandbox_spec_id,
                },
            ),
            spec=V1PodSpec(
                containers=[container],
                volumes=volumes,
                restart_policy='Never',
                image_pull_secrets=image_pull_secrets,
            ),
        )

    def _create_service_manifest(self, sandbox_id: str) -> V1Service:
        """Create a service manifest for the sandbox."""
        return V1Service(
            metadata=V1ObjectMeta(
                name=_get_service_name(sandbox_id),
                namespace=self.namespace,
                labels={'app': POD_LABEL, 'sandbox-id': sandbox_id},
            ),
            spec=V1ServiceSpec(
                selector={'app': POD_LABEL, 'sandbox-id': sandbox_id},
                type='ClusterIP',
                ports=[
                    V1ServicePort(port=CONTAINER_PORT, target_port='http', name='http'),
                    V1ServicePort(port=VSCODE_CONTAINER_PORT, target_port='vscode', name='vscode'),
                    V1ServicePort(port=WORKER_1_CONTAINER_PORT, target_port='worker1', name='worker1'),
                    V1ServicePort(port=WORKER_2_CONTAINER_PORT, target_port='worker2', name='worker2'),
                ],
            ),
        )

    def _create_vscode_ingress_manifest(self, sandbox_id: str) -> V1Ingress:
        """Create an ingress manifest for VSCode service on its own hostname."""
        # VSCode gets its own hostname so it receives requests at / (same as Docker runtime)
        vscode_host = self._build_vscode_ingress_host(sandbox_id)
        service_name = _get_service_name(sandbox_id)

        # TLS configuration
        tls = []
        if self.ingress_tls_secret:
            tls = [
                V1IngressTLS(
                    hosts=[vscode_host],
                    secret_name=self.ingress_tls_secret,
                )
            ]

        return V1Ingress(
            api_version='networking.k8s.io/v1',
            metadata=V1ObjectMeta(
                name=_get_vscode_ingress_name(sandbox_id),
                namespace=self.namespace,
                labels={'app': POD_LABEL, 'sandbox-id': sandbox_id},
                annotations={
                    'nginx.ingress.kubernetes.io/proxy-read-timeout': '3600',
                    'nginx.ingress.kubernetes.io/proxy-send-timeout': '3600',
                    'nginx.ingress.kubernetes.io/websocket-services': service_name,
                },
            ),
            spec=V1IngressSpec(
                ingress_class_name=self.ingress_class,
                rules=[
                    V1IngressRule(
                        host=vscode_host,
                        http=V1HTTPIngressRuleValue(
                            paths=[
                                V1HTTPIngressPath(
                                    path='/',
                                    path_type='Prefix',
                                    backend=V1IngressBackend(
                                        service=V1IngressServiceBackend(
                                            name=service_name,
                                            port=V1ServiceBackendPort(number=VSCODE_CONTAINER_PORT),
                                        )
                                    ),
                                ),
                            ]
                        ),
                    )
                ],
                tls=tls if tls else None,
            ),
        )

    def _create_worker1_ingress_manifest(self, sandbox_id: str) -> V1Ingress:
        """Create an ingress manifest for worker1 service."""
        ingress_host = self._build_ingress_host(sandbox_id)
        service_name = _get_service_name(sandbox_id)

        # TLS configuration
        tls = []
        if self.ingress_tls_secret:
            tls = [
                V1IngressTLS(
                    hosts=[ingress_host],
                    secret_name=self.ingress_tls_secret,
                )
            ]

        return V1Ingress(
            api_version='networking.k8s.io/v1',
            metadata=V1ObjectMeta(
                name=_get_worker1_ingress_name(sandbox_id),
                namespace=self.namespace,
                labels={'app': POD_LABEL, 'sandbox-id': sandbox_id},
                annotations={
                    'nginx.ingress.kubernetes.io/proxy-read-timeout': '3600',
                    'nginx.ingress.kubernetes.io/proxy-send-timeout': '3600',
                },
            ),
            spec=V1IngressSpec(
                ingress_class_name=self.ingress_class,
                rules=[
                    V1IngressRule(
                        host=ingress_host,
                        http=V1HTTPIngressRuleValue(
                            paths=[
                                V1HTTPIngressPath(
                                    path='/worker1',
                                    path_type='Prefix',
                                    backend=V1IngressBackend(
                                        service=V1IngressServiceBackend(
                                            name=service_name,
                                            port=V1ServiceBackendPort(number=WORKER_1_CONTAINER_PORT),
                                        )
                                    ),
                                ),
                            ]
                        ),
                    )
                ],
                tls=tls if tls else None,
            ),
        )

    def _create_worker2_ingress_manifest(self, sandbox_id: str) -> V1Ingress:
        """Create an ingress manifest for worker2 service."""
        ingress_host = self._build_ingress_host(sandbox_id)
        service_name = _get_service_name(sandbox_id)

        # TLS configuration
        tls = []
        if self.ingress_tls_secret:
            tls = [
                V1IngressTLS(
                    hosts=[ingress_host],
                    secret_name=self.ingress_tls_secret,
                )
            ]

        return V1Ingress(
            api_version='networking.k8s.io/v1',
            metadata=V1ObjectMeta(
                name=_get_worker2_ingress_name(sandbox_id),
                namespace=self.namespace,
                labels={'app': POD_LABEL, 'sandbox-id': sandbox_id},
                annotations={
                    'nginx.ingress.kubernetes.io/proxy-read-timeout': '3600',
                    'nginx.ingress.kubernetes.io/proxy-send-timeout': '3600',
                },
            ),
            spec=V1IngressSpec(
                ingress_class_name=self.ingress_class,
                rules=[
                    V1IngressRule(
                        host=ingress_host,
                        http=V1HTTPIngressRuleValue(
                            paths=[
                                V1HTTPIngressPath(
                                    path='/worker2',
                                    path_type='Prefix',
                                    backend=V1IngressBackend(
                                        service=V1IngressServiceBackend(
                                            name=service_name,
                                            port=V1ServiceBackendPort(number=WORKER_2_CONTAINER_PORT),
                                        )
                                    ),
                                ),
                            ]
                        ),
                    )
                ],
                tls=tls if tls else None,
            ),
        )

    def _create_agent_ingress_manifest(self, sandbox_id: str) -> V1Ingress:
        """Create an ingress manifest for agent server service."""
        ingress_host = self._build_ingress_host(sandbox_id)
        service_name = _get_service_name(sandbox_id)

        # TLS configuration
        tls = []
        if self.ingress_tls_secret:
            tls = [
                V1IngressTLS(
                    hosts=[ingress_host],
                    secret_name=self.ingress_tls_secret,
                )
            ]

        return V1Ingress(
            api_version='networking.k8s.io/v1',
            metadata=V1ObjectMeta(
                name=_get_agent_ingress_name(sandbox_id),
                namespace=self.namespace,
                labels={'app': POD_LABEL, 'sandbox-id': sandbox_id},
                annotations={
                    'nginx.ingress.kubernetes.io/proxy-read-timeout': '3600',
                    'nginx.ingress.kubernetes.io/proxy-send-timeout': '3600',
                },
            ),
            spec=V1IngressSpec(
                ingress_class_name=self.ingress_class,
                rules=[
                    V1IngressRule(
                        host=ingress_host,
                        http=V1HTTPIngressRuleValue(
                            paths=[
                                V1HTTPIngressPath(
                                    path='/',
                                    path_type='Prefix',
                                    backend=V1IngressBackend(
                                        service=V1IngressServiceBackend(
                                            name=service_name,
                                            port=V1ServiceBackendPort(number=CONTAINER_PORT),
                                        )
                                    ),
                                ),
                            ]
                        ),
                    )
                ],
                tls=tls if tls else None,
            ),
        )

    async def start_sandbox(
        self, sandbox_spec_id: str | None = None, sandbox_id: str | None = None
    ) -> SandboxInfo:
        """Start a new sandbox as a Kubernetes pod."""
        # Check sandbox limit
        await self.pause_old_sandboxes(self.max_num_sandboxes)

        # Get sandbox spec
        if sandbox_spec_id is None:
            sandbox_spec = await self.sandbox_spec_service.get_default_sandbox_spec()
        else:
            sandbox_spec = await self.sandbox_spec_service.get_sandbox_spec(sandbox_spec_id)

        if sandbox_spec is None:
            raise SandboxError(f'Sandbox spec not found: {sandbox_spec_id}')

        # Generate sandbox ID and session API key
        # Note: K8s resource names must be lowercase DNS-compatible
        actual_sandbox_id: str
        if sandbox_id is None:
            actual_sandbox_id = base62.encodebytes(os.urandom(12)).lower()
        else:
            actual_sandbox_id = sandbox_id.lower()
        session_api_key = base62.encodebytes(os.urandom(32))

        try:
            # Create PVC
            pvc_manifest = self._create_pvc_manifest(actual_sandbox_id)
            await self._run_in_executor(
                self.k8s_client.create_namespaced_persistent_volume_claim,
                namespace=self.namespace,
                body=pvc_manifest,
            )
            _logger.info(f'Created PVC for sandbox {actual_sandbox_id}')

            # Create Pod
            pod_manifest = self._create_pod_manifest(
                sandbox_id=actual_sandbox_id,
                image=sandbox_spec.id,  # id is the container image
                session_api_key=session_api_key,
                sandbox_spec_id=sandbox_spec.id,
                working_dir=sandbox_spec.working_dir,
                env_vars=sandbox_spec.initial_env,
            )
            await self._run_in_executor(
                self.k8s_client.create_namespaced_pod,
                namespace=self.namespace,
                body=pod_manifest,
            )
            _logger.info(f'Created pod for sandbox {actual_sandbox_id}')

            # Create Service
            service_manifest = self._create_service_manifest(actual_sandbox_id)
            await self._run_in_executor(
                self.k8s_client.create_namespaced_service,
                namespace=self.namespace,
                body=service_manifest,
            )
            _logger.info(f'Created service for sandbox {actual_sandbox_id}')

            # Create separate ingresses for each service
            # VSCode ingress with path rewrite
            vscode_ingress = self._create_vscode_ingress_manifest(actual_sandbox_id)
            await self._run_in_executor(
                self.k8s_networking_client.create_namespaced_ingress,
                namespace=self.namespace,
                body=vscode_ingress,
            )
            _logger.info(f'Created VSCode ingress for sandbox {actual_sandbox_id}')

            # Worker1 ingress
            worker1_ingress = self._create_worker1_ingress_manifest(actual_sandbox_id)
            await self._run_in_executor(
                self.k8s_networking_client.create_namespaced_ingress,
                namespace=self.namespace,
                body=worker1_ingress,
            )
            _logger.info(f'Created worker1 ingress for sandbox {actual_sandbox_id}')

            # Worker2 ingress
            worker2_ingress = self._create_worker2_ingress_manifest(actual_sandbox_id)
            await self._run_in_executor(
                self.k8s_networking_client.create_namespaced_ingress,
                namespace=self.namespace,
                body=worker2_ingress,
            )
            _logger.info(f'Created worker2 ingress for sandbox {actual_sandbox_id}')

            # Agent server ingress
            agent_ingress = self._create_agent_ingress_manifest(actual_sandbox_id)
            await self._run_in_executor(
                self.k8s_networking_client.create_namespaced_ingress,
                namespace=self.namespace,
                body=agent_ingress,
            )
            _logger.info(f'Created agent ingress for sandbox {actual_sandbox_id}')

            # Return sandbox info
            return SandboxInfo(
                id=_get_pod_name(actual_sandbox_id),
                created_by_user_id=None,
                sandbox_spec_id=sandbox_spec.id,
                status=SandboxStatus.STARTING,
                session_api_key=session_api_key,
                exposed_urls=self._build_exposed_urls(actual_sandbox_id, session_api_key),
                created_at=datetime.now(timezone.utc),
            )

        except ApiException as e:
            _logger.error(f'Error creating sandbox {actual_sandbox_id}: {e}')
            # Cleanup on failure
            await self._cleanup_sandbox_resources(actual_sandbox_id)
            raise SandboxError(f'Failed to create sandbox: {e}')

    async def _cleanup_sandbox_resources(self, sandbox_id: str):
        """Clean up all Kubernetes resources for a sandbox."""
        pod_name = _get_pod_name(sandbox_id) if not sandbox_id.startswith(POD_NAME_PREFIX) else sandbox_id
        # Extract the actual sandbox_id if pod_name was passed
        actual_sandbox_id = sandbox_id
        if sandbox_id.startswith(POD_NAME_PREFIX):
            actual_sandbox_id = sandbox_id[len(POD_NAME_PREFIX):]

        # Delete all ingresses
        ingress_names = [
            _get_vscode_ingress_name(actual_sandbox_id),
            _get_worker1_ingress_name(actual_sandbox_id),
            _get_worker2_ingress_name(actual_sandbox_id),
            _get_agent_ingress_name(actual_sandbox_id),
        ]
        for ingress_name in ingress_names:
            try:
                await self._run_in_executor(
                    self.k8s_networking_client.delete_namespaced_ingress,
                    name=ingress_name,
                    namespace=self.namespace,
                )
                _logger.info(f'Deleted ingress {ingress_name} for sandbox {actual_sandbox_id}')
            except ApiException:
                pass

        # Delete service
        try:
            await self._run_in_executor(
                self.k8s_client.delete_namespaced_service,
                name=_get_service_name(actual_sandbox_id),
                namespace=self.namespace,
            )
            _logger.info(f'Deleted service for sandbox {actual_sandbox_id}')
        except ApiException:
            pass

        # Delete pod
        try:
            await self._run_in_executor(
                self.k8s_client.delete_namespaced_pod,
                name=pod_name,
                namespace=self.namespace,
            )
            _logger.info(f'Deleted pod for sandbox {actual_sandbox_id}')
        except ApiException:
            pass

        # Delete PVC
        try:
            await self._run_in_executor(
                self.k8s_client.delete_namespaced_persistent_volume_claim,
                name=_get_pvc_name(actual_sandbox_id),
                namespace=self.namespace,
            )
            _logger.info(f'Deleted PVC for sandbox {actual_sandbox_id}')
        except ApiException:
            pass

    async def pause_sandbox(self, sandbox_id: str) -> bool:
        """Pause a sandbox by deleting its pod (keeping PVC for resume)."""
        pod_name = _get_pod_name(sandbox_id) if not sandbox_id.startswith(POD_NAME_PREFIX) else sandbox_id
        try:
            await self._run_in_executor(
                self.k8s_client.delete_namespaced_pod,
                name=pod_name,
                namespace=self.namespace,
            )
            _logger.info(f'Paused sandbox {sandbox_id} (deleted pod)')
            return True
        except ApiException as e:
            if e.status == 404:
                return False
            _logger.error(f'Error pausing sandbox {sandbox_id}: {e}')
            raise SandboxError(f'Failed to pause sandbox: {e}')

    async def resume_sandbox(self, sandbox_id: str) -> bool:
        """Resume a paused sandbox by recreating its pod."""
        # For now, resume is not fully implemented as we'd need to store
        # sandbox configuration somewhere. Return False to indicate
        # the sandbox should be started fresh.
        _logger.warning(f'Resume not fully implemented for sandbox {sandbox_id}')
        return False

    async def delete_sandbox(self, sandbox_id: str) -> bool:
        """Delete a sandbox and all its resources."""
        try:
            await self._cleanup_sandbox_resources(sandbox_id)
            return True
        except Exception as e:
            _logger.error(f'Error deleting sandbox {sandbox_id}: {e}')
            return False


class KubernetesSandboxServiceInjector(SandboxServiceInjector):
    """Dependency injector for Kubernetes sandbox services."""

    namespace: str = Field(
        default='default',
        description='Kubernetes namespace for sandbox pods',
    )
    ingress_domain: str = Field(
        default='sandbox.openhands.local',
        description=(
            'Base domain for sandbox ingress. '
            'Each sandbox will be accessible at {sandbox-id}.{ingress_domain}. '
            'Configure via OH_K8S_INGRESS_DOMAIN environment variable.'
        ),
    )
    ingress_class: str | None = Field(
        default='nginx',
        description='Ingress class name for the sandbox ingress. Set to the name of your ingress controller.',
    )
    ingress_tls_secret: str | None = Field(
        default=None,
        description='TLS secret name for ingress. If not set, HTTP will be used.',
    )
    ingress_port: int | None = Field(
        default=None,
        description=(
            'Port to include in external sandbox URLs. '
            'For local development with Kind/port-forwarding, set to the exposed port (e.g., 8080). '
            'In production with proper DNS/load balancer, leave as None.'
        ),
    )
    pvc_storage_class: str = Field(
        default='',
        description='Storage class for sandbox PVCs. Empty for default.',
    )
    pvc_storage_size: str = Field(
        default='2Gi',
        description='Size of PVC for each sandbox.',
    )
    resource_cpu_request: str = Field(
        default='500m',
        description='CPU request for sandbox pods.',
    )
    resource_memory_request: str = Field(
        default='1Gi',
        description='Memory request for sandbox pods.',
    )
    resource_memory_limit: str = Field(
        default='2Gi',
        description='Memory limit for sandbox pods.',
    )
    image_pull_secret: str | None = Field(
        default=None,
        description='Image pull secret for private registries.',
    )
    max_num_sandboxes: int = Field(
        default=10,
        description='Maximum number of sandboxes allowed to run simultaneously.',
    )
    privileged: bool = Field(
        default=False,
        description='Whether to run sandbox containers in privileged mode.',
    )
    internal_app_url: str | None = Field(
        default=None,
        description=(
            'Internal Kubernetes service URL for sandbox-to-app communication. '
            'This should be the K8s internal DNS URL (e.g., http://openhands.openhands.svc.cluster.local:3000). '
            'Used for webhooks. If not set, falls back to web_url.'
        ),
    )

    async def inject(
        self, state: InjectorState, request: Request | None = None
    ) -> AsyncGenerator[SandboxService, None]:
        """Inject the Kubernetes sandbox service."""
        from openhands.app_server.config import (
            get_global_config,
            get_httpx_client,
            get_sandbox_spec_service,
        )

        # Get web_url from global config
        config = get_global_config()
        web_url = config.web_url

        # Initialize Kubernetes client
        k8s_client, k8s_networking_client = _init_kubernetes_client()

        async with (
            get_httpx_client(state) as httpx_client,
            get_sandbox_spec_service(state) as sandbox_spec_service,
        ):
            yield KubernetesSandboxService(
                sandbox_spec_service=sandbox_spec_service,
                k8s_client=k8s_client,
                k8s_networking_client=k8s_networking_client,
                httpx_client=httpx_client,
                namespace=self.namespace,
                ingress_domain=self.ingress_domain,
                ingress_class=self.ingress_class,
                ingress_tls_secret=self.ingress_tls_secret,
                ingress_port=self.ingress_port,
                pvc_storage_class=self.pvc_storage_class,
                pvc_storage_size=self.pvc_storage_size,
                resource_cpu_request=self.resource_cpu_request,
                resource_memory_request=self.resource_memory_request,
                resource_memory_limit=self.resource_memory_limit,
                image_pull_secret=self.image_pull_secret,
                max_num_sandboxes=self.max_num_sandboxes,
                web_url=web_url,
                internal_app_url=self.internal_app_url,
                privileged=self.privileged,
            )


def get_default_kubernetes_sandbox_specs() -> list[SandboxSpecInfo]:
    """Get the default sandbox specs for Kubernetes runtime.

    These are the same defaults as Docker, but without needing Docker to be present.
    The kubelet will pull images when pods are created.
    """
    return [
        SandboxSpecInfo(
            id=get_agent_server_image(),
            command=['--port', '8000'],
            initial_env={
                'OPENVSCODE_SERVER_ROOT': '/openhands/.openvscode-server',
                'OH_ENABLE_VNC': '0',
                'LOG_JSON': 'true',
                'OH_CONVERSATIONS_PATH': '/workspace/conversations',
                'OH_BASH_EVENTS_DIR': '/workspace/bash_events',
                'PYTHONUNBUFFERED': '1',
                'ENV_LOG_LEVEL': '20',
                **get_agent_server_env(),
            },
            working_dir='/workspace/project',
        )
    ]


class KubernetesSandboxSpecServiceInjector(SandboxSpecServiceInjector):
    """Sandbox spec service injector for Kubernetes runtime.

    Unlike DockerSandboxSpecServiceInjector, this doesn't require Docker
    to be present and doesn't try to pull images. The kubelet will handle
    image pulling when sandbox pods are created.
    """

    specs: list[SandboxSpecInfo] = Field(
        default_factory=get_default_kubernetes_sandbox_specs,
        description='Preset list of sandbox specs for Kubernetes',
    )

    async def inject(
        self, state: InjectorState, request: Request | None = None
    ) -> AsyncGenerator[SandboxSpecService, None]:
        """Inject the Kubernetes sandbox spec service."""
        yield PresetSandboxSpecService(specs=self.specs)
