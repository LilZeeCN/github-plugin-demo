"""
用户认证服务模块
提供登录、注册、密码验证等基础认证功能
"""

import hashlib
import secrets
from datetime import datetime, timedelta
from typing import Optional, Dict
from collections import defaultdict


class AuthService:
    """用户认证服务类"""

    def __init__(self, max_attempts: int = 5, window_minutes: int = 15):
        self.users: Dict[str, Dict] = {}
        self.sessions: Dict[str, Dict] = {}
        self.login_attempts: Dict[str, list] = defaultdict(list)
        self.max_attempts = max_attempts
        self.window_minutes = window_minutes

    def hash_password(self, password: str) -> str:
        """使用 SHA-256 哈希密码"""
        return hashlib.sha256(password.encode()).hexdigest()

    def register(self, username: str, password: str) -> bool:
        """
        注册新用户

        Args:
            username: 用户名
            password: 密码

        Returns:
            注册是否成功
        """
        if username in self.users:
            return False

        self.users[username] = {
            'password_hash': self.hash_password(password),
            'created_at': datetime.now()
        }
        return True

    def login(self, username: str, password: str) -> Optional[str]:
        """
        用户登录（带限流保护）

        Args:
            username: 用户名
            password: 密码

        Returns:
            登录成功返回 session_token，失败返回 None
        """
        # 检查限流
        if self._is_rate_limited(username):
            return None

        # 记录登录尝试
        self._record_login_attempt(username)

        user = self.users.get(username)
        if not user:
            return None

        if user['password_hash'] != self.hash_password(password):
            return None

        # 创建 session token
        token = secrets.token_hex(32)
        self.sessions[token] = {
            'username': username,
            'expires_at': datetime.now() + timedelta(hours=24)
        }
        return token

    def verify_token(self, token: str) -> Optional[str]:
        """
        验证 session token

        Args:
            token: session token

        Returns:
            有效返回用户名，无效返回 None
        """
        session = self.sessions.get(token)
        if not session:
            return None

        if datetime.now() > session['expires_at']:
            del self.sessions[token]
            return None

        return session['username']

    def logout(self, token: str) -> bool:
        """
        用户登出

        Args:
            token: session token

        Returns:
            登出是否成功
        """
        if token in self.sessions:
            del self.sessions[token]
            return True
        return False

    def _is_rate_limited(self, identifier: str) -> bool:
        """
        检查是否触发限流

        Args:
            identifier: 用户标识（IP 或用户名）

        Returns:
            是否被限流
        """
        now = datetime.now()
        cutoff = now - timedelta(minutes=self.window_minutes)

        # 清理过期记录
        self.login_attempts[identifier] = [
            attempt for attempt in self.login_attempts[identifier]
            if attempt > cutoff
        ]

        return len(self.login_attempts[identifier]) >= self.max_attempts

    def _record_login_attempt(self, identifier: str):
        """
        记录登录尝试

        Args:
            identifier: 用户标识（IP 或用户名）
        """
        self.login_attempts[identifier].append(datetime.now())

    def get_remaining_attempts(self, identifier: str) -> int:
        """
        获取剩余登录尝试次数

        Args:
            identifier: 用户标识

        Returns:
            剩余尝试次数
        """
        now = datetime.now()
        cutoff = now - timedelta(minutes=self.window_minutes)

        # 清理过期记录
        self.login_attempts[identifier] = [
            attempt for attempt in self.login_attempts[identifier]
            if attempt > cutoff
        ]

        return max(0, self.max_attempts - len(self.login_attempts[identifier]))
