from .main import cli
from .shadowtls_vaydns_cmds import register_shadowtls_vaydns_commands
from .ecosystem_v246_cmds import register_ecosystem_v246_commands

register_shadowtls_vaydns_commands(cli)
register_ecosystem_v246_commands(cli)

__all__ = ["cli", "register_shadowtls_vaydns_commands", "register_ecosystem_v246_commands"]
