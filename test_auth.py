"""
AuthService 单元测试
使用 pytest 框架
"""

import pytest
from auth import AuthService


class TestAuthService:
    """AuthService 测试类"""

    def setup_method(self):
        """每个测试方法前执行"""
        self.auth = AuthService()

    def test_register_success(self):
        """测试成功注册"""
        assert self.auth.register("testuser", "password123") == True
        assert "testuser" in self.auth.users

    def test_register_duplicate(self):
        """测试重复注册"""
        self.auth.register("testuser", "password123")
        assert self.auth.register("testuser", "different") == False

    def test_login_success(self):
        """测试成功登录"""
        self.auth.register("testuser", "password123")
        token = self.auth.login("testuser", "password123")
        assert token is not None
        assert len(token) == 64  # 32 bytes = 64 hex chars

    def test_login_wrong_password(self):
        """测试错误密码登录"""
        self.auth.register("testuser", "password123")
        assert self.auth.login("testuser", "wrongpass") is None

    def test_login_nonexistent_user(self):
        """测试不存在用户登录"""
        assert self.auth.login("nobody", "password") is None

    def test_token_verification(self):
        """测试 token 验证"""
        self.auth.register("testuser", "password123")
        token = self.auth.login("testuser", "password123")
        assert self.auth.verify_token(token) == "testuser"

    def test_invalid_token(self):
        """测试无效 token"""
        assert self.auth.verify_token("invalid_token") is None

    def test_logout(self):
        """测试登出"""
        self.auth.register("testuser", "password123")
        token = self.auth.login("testuser", "password123")
        assert self.auth.logout(token) == True
        assert self.auth.verify_token(token) is None
