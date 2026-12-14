from .main import cli
from .shadowtls_vaydns_cmds import register_shadowtls_vaydns_commands

register_shadowtls_vaydns_commands(cli)

__all__ = ["cli", "register_shadowtls_vaydns_commands"]
