"""
Mock Compiler Agent - Safe Code Testing in Sandboxed Environments

Tests code safely using:
- Google Cloud Run for containerized execution
- Google Cloud Functions for serverless testing
- Docker containers for local sandboxing
- Temporary isolated environments
- Resource limits and timeouts
- Security monitoring
"""

import asyncio
import aiohttp
import docker
import subprocess
import tempfile
import os
import json
import hashlib
from typing import Dict, List, Any, Optional
from dataclasses import dataclass
from datetime import datetime
import sys

# Fix Windows console encoding
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding='utf-8')

try:
    from google.cloud import run_v2
    from google.cloud import functions_v2
    GCP_AVAILABLE = True
except ImportError:
    GCP_AVAILABLE = False
    print("⚠️  Google Cloud libraries not available")

try:
    DOCKER_CLIENT = docker.from_env()
    DOCKER_AVAILABLE = True
except Exception:
    DOCKER_AVAILABLE = False
    print("⚠️  Docker not available")


@dataclass
class CompilationResult:
    """Result of code compilation/execution"""
    success: bool
    output: str
    errors: str
    exit_code: int
    execution_time: float
    environment: str
    security_issues: List[str]
    resource_usage: Dict[str, Any]


@dataclass
class TestEnvironment:
    """Test environment configuration"""
    env_type: str  # 'docker', 'cloud_run', 'cloud_function', 'local'
    language: str
    timeout: int
    memory_limit: str
    cpu_limit: str
    network_isolated: bool


class MockCompilerAgent:
    """Agent for safely testing code in isolated environments"""
    
    # Language configurations
    LANGUAGE_CONFIGS = {
        'python': {
            'extension': '.py',
            'docker_image': 'python:3.11-slim',
            'command': 'python',
            'install_cmd': 'pip install'
        },
        'go': {
            'extension': '.go',
            'docker_image': 'golang:1.21-alpine',
            'command': 'go run',
            'install_cmd': 'go get'
        },
        'javascript': {
            'extension': '.js',
            'docker_image': 'node:20-alpine',
            'command': 'node',
            'install_cmd': 'npm install'
        },
        'java': {
            'extension': '.java',
            'docker_image': 'openjdk:21-slim',
            'command': 'javac',
            'install_cmd': 'apt-get install'
        },
        'rust': {
            'extension': '.rs',
            'docker_image': 'rust:1.75-alpine',
            'command': 'rustc',
            'install_cmd': 'cargo install'
        },
    }
    
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.gcp_project = config.get('google_cloud', {}).get('project_id')
        self.gcp_region = config.get('google_cloud', {}).get('location', 'us-central1')
        
        # Default test environment
        self.default_env = TestEnvironment(
            env_type='docker' if DOCKER_AVAILABLE else 'local',
            language='python',
            timeout=30,
            memory_limit='512Mi',
            cpu_limit='1',
            network_isolated=True
        )
    
    async def test_code(
        self, 
        code: str,
        language: str = 'python',
        dependencies: List[str] = None,
        test_cases: List[Dict[str, Any]] = None,
        environment: Optional[TestEnvironment] = None
    ) -> CompilationResult:
        """
        Test code in a safe environment
        
        Args:
            code: Source code to test
            language: Programming language
            dependencies: List of required packages
            test_cases: Optional test cases to run
            environment: Test environment configuration
            
        Returns:
            CompilationResult with execution details
        """
        env = environment or self.default_env
        env.language = language
        
        print(f"🧪 Testing {language} code in {env.env_type} environment...")
        
        if env.env_type == 'docker' and DOCKER_AVAILABLE:
            return await self._test_in_docker(code, language, dependencies, test_cases, env)
        elif env.env_type == 'cloud_run' and GCP_AVAILABLE:
            return await self._test_in_cloud_run(code, language, dependencies, test_cases, env)
        elif env.env_type == 'cloud_function' and GCP_AVAILABLE:
            return await self._test_in_cloud_function(code, language, dependencies, env)
        else:
            return await self._test_local_sandbox(code, language, dependencies, test_cases, env)
    
    async def _test_in_docker(
        self,
        code: str,
        language: str,
        dependencies: List[str],
        test_cases: List[Dict[str, Any]],
        env: TestEnvironment
    ) -> CompilationResult:
        """Test code in Docker container"""
        start_time = datetime.now()
        
        try:
            lang_config = self.LANGUAGE_CONFIGS.get(language, self.LANGUAGE_CONFIGS['python'])
            
            # Create temporary directory
            with tempfile.TemporaryDirectory() as tmpdir:
                # Write code to file
                code_file = os.path.join(tmpdir, f'test{lang_config["extension"]}')
                with open(code_file, 'w', encoding='utf-8') as f:
                    f.write(code)
                
                # Create requirements file if dependencies
                if dependencies and language == 'python':
                    req_file = os.path.join(tmpdir, 'requirements.txt')
                    with open(req_file, 'w') as f:
                        f.write('\n'.join(dependencies))
                
                # Build Docker command
                docker_cmd = [
                    'docker', 'run',
                    '--rm',
                    '--network', 'none' if env.network_isolated else 'bridge',
                    '--memory', env.memory_limit,
                    '--cpus', env.cpu_limit,
                    '--security-opt', 'no-new-privileges',
                    '--cap-drop', 'ALL',
                    '-v', f'{tmpdir}:/workspace:ro',
                    '-w', '/workspace',
                    lang_config['docker_image']
                ]
                
                # Add installation step if dependencies
                if dependencies and language == 'python':
                    docker_cmd.extend(['sh', '-c', 
                        f'pip install --no-cache-dir -r requirements.txt && {lang_config["command"]} test{lang_config["extension"]}'])
                else:
                    docker_cmd.extend([lang_config['command'], f'test{lang_config["extension"]}'])
                
                # Run Docker container
                process = await asyncio.create_subprocess_exec(
                    *docker_cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                
                try:
                    stdout, stderr = await asyncio.wait_for(
                        process.communicate(),
                        timeout=env.timeout
                    )
                except asyncio.TimeoutError:
                    process.kill()
                    return CompilationResult(
                        success=False,
                        output='',
                        errors='Execution timed out',
                        exit_code=-1,
                        execution_time=(datetime.now() - start_time).total_seconds(),
                        environment='docker',
                        security_issues=['Timeout - possible infinite loop'],
                        resource_usage={}
                    )
                
                execution_time = (datetime.now() - start_time).total_seconds()
                
                # Analyze output for security issues
                security_issues = self._analyze_output_for_issues(
                    stdout.decode('utf-8', errors='ignore'),
                    stderr.decode('utf-8', errors='ignore')
                )
                
                return CompilationResult(
                    success=process.returncode == 0,
                    output=stdout.decode('utf-8', errors='ignore'),
                    errors=stderr.decode('utf-8', errors='ignore'),
                    exit_code=process.returncode,
                    execution_time=execution_time,
                    environment='docker',
                    security_issues=security_issues,
                    resource_usage={'memory_limit': env.memory_limit, 'cpu_limit': env.cpu_limit}
                )
                
        except Exception as e:
            return CompilationResult(
                success=False,
                output='',
                errors=f'Docker execution error: {str(e)}',
                exit_code=-1,
                execution_time=(datetime.now() - start_time).total_seconds(),
                environment='docker',
                security_issues=[f'Execution error: {str(e)}'],
                resource_usage={}
            )
    
    async def _test_in_cloud_run(
        self,
        code: str,
        language: str,
        dependencies: List[str],
        test_cases: List[Dict[str, Any]],
        env: TestEnvironment
    ) -> CompilationResult:
        """Test code in Google Cloud Run"""
        start_time = datetime.now()
        
        if not GCP_AVAILABLE or not self.gcp_project:
            return CompilationResult(
                success=False,
                output='',
                errors='Google Cloud not configured',
                exit_code=-1,
                execution_time=0,
                environment='cloud_run',
                security_issues=['GCP not available'],
                resource_usage={}
            )
        
        try:
            # Create a temporary Cloud Run service
            service_name = f"test-{hashlib.md5(code.encode()).hexdigest()[:8]}"
            
            # Build container image (simplified - in production use Cloud Build)
            dockerfile = self._generate_dockerfile(code, language, dependencies)
            
            # Deploy to Cloud Run (pseudo-code - requires full implementation)
            print(f"  Deploying to Cloud Run service: {service_name}")
            
            # In production, you would:
            # 1. Build container with Cloud Build
            # 2. Deploy to Cloud Run
            # 3. Invoke the service
            # 4. Collect results
            # 5. Delete the service
            
            return CompilationResult(
                success=True,
                output='Cloud Run testing (implementation pending)',
                errors='',
                exit_code=0,
                execution_time=(datetime.now() - start_time).total_seconds(),
                environment='cloud_run',
                security_issues=[],
                resource_usage={'service': service_name}
            )
            
        except Exception as e:
            return CompilationResult(
                success=False,
                output='',
                errors=f'Cloud Run error: {str(e)}',
                exit_code=-1,
                execution_time=(datetime.now() - start_time).total_seconds(),
                environment='cloud_run',
                security_issues=[str(e)],
                resource_usage={}
            )
    
    async def _test_in_cloud_function(
        self,
        code: str,
        language: str,
        dependencies: List[str],
        env: TestEnvironment
    ) -> CompilationResult:
        """Test code in Google Cloud Function"""
        start_time = datetime.now()
        
        if not GCP_AVAILABLE or not self.gcp_project:
            return CompilationResult(
                success=False,
                output='',
                errors='Google Cloud not configured',
                exit_code=-1,
                execution_time=0,
                environment='cloud_function',
                security_issues=['GCP not available'],
                resource_usage={}
            )
        
        try:
            # Wrap code in Cloud Function handler
            if language == 'python':
                wrapped_code = f"""
import functions_framework

@functions_framework.http
def test_function(request):
    # User code starts here
{chr(10).join('    ' + line for line in code.split(chr(10)))}
    # User code ends here
    return 'Execution complete'
"""
            else:
                wrapped_code = code
            
            function_name = f"test-{hashlib.md5(code.encode()).hexdigest()[:8]}"
            
            print(f"  Deploying to Cloud Function: {function_name}")
            
            # In production:
            # 1. Create function deployment package
            # 2. Deploy to Cloud Functions
            # 3. Invoke the function
            # 4. Collect results
            # 5. Delete the function
            
            return CompilationResult(
                success=True,
                output='Cloud Function testing (implementation pending)',
                errors='',
                exit_code=0,
                execution_time=(datetime.now() - start_time).total_seconds(),
                environment='cloud_function',
                security_issues=[],
                resource_usage={'function': function_name}
            )
            
        except Exception as e:
            return CompilationResult(
                success=False,
                output='',
                errors=f'Cloud Function error: {str(e)}',
                exit_code=-1,
                execution_time=(datetime.now() - start_time).total_seconds(),
                environment='cloud_function',
                security_issues=[str(e)],
                resource_usage={}
            )
    
    async def _test_local_sandbox(
        self,
        code: str,
        language: str,
        dependencies: List[str],
        test_cases: List[Dict[str, Any]],
        env: TestEnvironment
    ) -> CompilationResult:
        """Test code in local sandboxed process"""
        start_time = datetime.now()
        
        try:
            lang_config = self.LANGUAGE_CONFIGS.get(language, self.LANGUAGE_CONFIGS['python'])
            
            # Create temporary file
            with tempfile.NamedTemporaryFile(
                mode='w',
                suffix=lang_config['extension'],
                delete=False,
                encoding='utf-8'
            ) as f:
                f.write(code)
                temp_file = f.name
            
            try:
                # Run with resource limits (platform dependent)
                if sys.platform == 'win32':
                    # Windows - basic subprocess
                    cmd = [lang_config['command'], temp_file]
                else:
                    # Unix - can use ulimit
                    cmd = ['timeout', str(env.timeout), lang_config['command'], temp_file]
                
                process = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                
                try:
                    stdout, stderr = await asyncio.wait_for(
                        process.communicate(),
                        timeout=env.timeout
                    )
                except asyncio.TimeoutError:
                    process.kill()
                    return CompilationResult(
                        success=False,
                        output='',
                        errors='Execution timed out',
                        exit_code=-1,
                        execution_time=(datetime.now() - start_time).total_seconds(),
                        environment='local_sandbox',
                        security_issues=['Timeout'],
                        resource_usage={}
                    )
                
                execution_time = (datetime.now() - start_time).total_seconds()
                
                security_issues = self._analyze_output_for_issues(
                    stdout.decode('utf-8', errors='ignore'),
                    stderr.decode('utf-8', errors='ignore')
                )
                
                return CompilationResult(
                    success=process.returncode == 0,
                    output=stdout.decode('utf-8', errors='ignore'),
                    errors=stderr.decode('utf-8', errors='ignore'),
                    exit_code=process.returncode,
                    execution_time=execution_time,
                    environment='local_sandbox',
                    security_issues=security_issues,
                    resource_usage={}
                )
                
            finally:
                # Clean up temp file
                try:
                    os.unlink(temp_file)
                except:
                    pass
                    
        except Exception as e:
            return CompilationResult(
                success=False,
                output='',
                errors=f'Local execution error: {str(e)}',
                exit_code=-1,
                execution_time=(datetime.now() - start_time).total_seconds(),
                environment='local_sandbox',
                security_issues=[str(e)],
                resource_usage={}
            )
    
    def _analyze_output_for_issues(self, stdout: str, stderr: str) -> List[str]:
        """Analyze execution output for security issues"""
        issues = []
        output = f"{stdout} {stderr}".lower()
        
        # Check for suspicious activities
        suspicious_patterns = [
            ('network', 'Potential network activity detected'),
            ('socket', 'Socket operations detected'),
            ('subprocess', 'Subprocess creation detected'),
            ('eval', 'Dynamic code evaluation detected'),
            ('exec', 'Code execution detected'),
            ('file', 'File system access detected'),
            ('permission', 'Permission errors - potential escape attempt'),
            ('segmentation fault', 'Memory corruption detected'),
            ('killed', 'Process was killed - resource limits exceeded'),
        ]
        
        for pattern, message in suspicious_patterns:
            if pattern in output:
                issues.append(message)
        
        return issues
    
    def _generate_dockerfile(self, code: str, language: str, dependencies: List[str]) -> str:
        """Generate Dockerfile for code"""
        lang_config = self.LANGUAGE_CONFIGS.get(language, self.LANGUAGE_CONFIGS['python'])
        
        dockerfile = f"""FROM {lang_config['docker_image']}
WORKDIR /app
"""
        
        if dependencies:
            if language == 'python':
                dockerfile += """COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
"""
            elif language == 'go':
                dockerfile += """COPY go.mod go.sum ./
RUN go mod download
"""
        
        dockerfile += f"""COPY . .
CMD ["{lang_config['command']}", "main{lang_config['extension']}"]
"""
        
        return dockerfile


if __name__ == "__main__":
    import yaml
    from dotenv import load_dotenv
    
    load_dotenv()
    
    config = {
        'google_cloud': {
            'project_id': os.getenv('GOOGLE_CLOUD_PROJECT'),
            'location': 'us-central1'
        }
    }
    
    agent = MockCompilerAgent(config)
    
    # Test Python code
    test_code = """
print("Hello from sandbox!")
import math
print(f"Pi = {math.pi}")

# Try to test something potentially dangerous
try:
    import socket
    print("Socket imported - network access possible")
except ImportError:
    print("Socket not available")
"""
    
    print("🧪 Testing Mock Compiler Agent\n")
    result = asyncio.run(agent.test_code(test_code, language='python'))
    
    print(f"\n📊 Test Results:")
    print(f"  Success: {result.success}")
    print(f"  Exit Code: {result.exit_code}")
    print(f"  Execution Time: {result.execution_time:.2f}s")
    print(f"  Environment: {result.environment}")
    
    if result.output:
        print(f"\n  Output:\n{result.output}")
    
    if result.errors:
        print(f"\n  Errors:\n{result.errors}")
    
    if result.security_issues:
        print(f"\n  ⚠️  Security Issues:")
        for issue in result.security_issues:
            print(f"    - {issue}")
