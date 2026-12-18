from .agent_sdk import (
    AutonomousBlackoutAgent,
    dispatch_agent_tool_call,
    export_ollama_tool_schemas,
    export_openai_tool_schemas,
)
from .server import KDNMCPServer, TOOLS_SCHEMA
from .shadowtls_vaydns_tools import (
    SHADOWTLS_VAYDNS_TOOL_NAMES,
    SHADOWTLS_VAYDNS_TOOLS_SCHEMA,
    dispatch_shadowtls_vaydns_tool,
    install_shadowtls_vaydns_mcp_extensions,
)
from .triage_playbook import (
    TRIAGE_PRESETS,
    TRIAGE_SCHEMA_VERSION,
    AlertStormCorrelator,
    PlaybookCompiler,
    PlaybookExecutor,
    PlaybookStep,
    RecoveryPlaybook,
    TriageDiagnosis,
    build_os_rollback_plan,
    generate_triage_timeline,
    run_live_triage_playbook_test,
    run_triage_compile,
    seal_playbook,
    verify_playbook_signature,
)
from .ecosystem_v246_tools import (
    ECOSYSTEM_V246_TOOL_NAMES,
    ECOSYSTEM_V246_TOOLS_SCHEMA,
    dispatch_ecosystem_v246_tool,
    install_ecosystem_v246_mcp_extensions,
)
from .v247_tools import (
    V247_TOOL_NAMES,
    V247_TOOLS_SCHEMA,
    dispatch_v247_tool,
    install_v247_mcp_extensions,
)
from .v250_tools import (
    V250_TOOL_NAMES,
    V250_TOOLS_SCHEMA,
    dispatch_v250_tool,
    install_v250_mcp_extensions,
)
from .v251_tools import (
    V251_TOOL_NAMES,
    V251_TOOLS_SCHEMA,
    dispatch_v251_tool,
    install_v251_mcp_extensions,
)
from .v252_tools import (
    V252_TOOL_NAMES,
    V252_TOOLS_SCHEMA,
    dispatch_v252_tool,
    install_v252_mcp_extensions,
)
from .v253_tools import (
    V253_TOOL_NAMES,
    V253_TOOLS_SCHEMA,
    dispatch_v253_tool,
    install_v253_mcp_extensions,
)
from .v254_tools import (
    V254_TOOL_NAMES,
    V254_TOOLS_SCHEMA,
    dispatch_v254_tool,
    install_v254_mcp_extensions,
)
from .v255_tools import (
    V255_TOOL_NAMES,
    V255_TOOLS_SCHEMA,
    dispatch_v255_tool,
    install_v255_mcp_extensions,
)
from .v256_tools import (
    V256_TOOL_NAMES,
    V256_TOOLS_SCHEMA,
    dispatch_v256_tool,
    install_v256_mcp_extensions,
)
from .v257_tools import (
    V257_TOOL_NAMES,
    V257_TOOLS_SCHEMA,
    dispatch_v257_tool,
    install_v257_mcp_extensions,
)
from .v258_tools import (
    V258_TOOL_NAMES,
    V258_TOOLS_SCHEMA,
    dispatch_v258_tool,
    install_v258_mcp_extensions,
)
from .v259_tools import (
    V259_TOOL_NAMES,
    V259_TOOLS_SCHEMA,
    dispatch_v259_tool,
    install_v259_mcp_extensions,
)
from .v260_tools import (
    V260_TOOL_NAMES,
    V260_TOOLS_SCHEMA,
    dispatch_v260_tool,
    install_v260_mcp_extensions,
)
from .v261_tools import (
    V261_TOOL_NAMES,
    V261_TOOLS_SCHEMA,
    dispatch_v261_tool,
    install_v261_mcp_extensions,
)
from .v262_tools import (
    V262_TOOL_NAMES,
    V262_TOOLS_SCHEMA,
    dispatch_v262_tool,
    install_v262_mcp_extensions,
)
from .v263_tools import (
    V263_TOOL_NAMES,
    V263_TOOLS_SCHEMA,
    dispatch_v263_tool,
    install_v263_mcp_extensions,
)
from .v264_tools import (
    V264_TOOL_NAMES,
    V264_TOOLS_SCHEMA,
    dispatch_v264_tool,
    install_v264_mcp_extensions,
)
from .v265_tools import (
    V265_TOOL_NAMES,
    V265_TOOLS_SCHEMA,
    dispatch_v265_tool,
    install_v265_mcp_extensions,
)
from .v266_tools import (
    V266_TOOL_NAMES,
    V266_TOOLS_SCHEMA,
    dispatch_v266_tool,
    install_v266_mcp_extensions,
)
from .v267_tools import (
    V267_TOOL_NAMES,
    V267_TOOLS_SCHEMA,
    dispatch_v267_tool,
    install_v267_mcp_extensions,
)
from .v268_tools import (
    V268_TOOL_NAMES,
    V268_TOOLS_SCHEMA,
    dispatch_v268_tool,
    install_v268_mcp_extensions,
)
from .v269_tools import (
    V269_TOOL_NAMES,
    V269_TOOLS_SCHEMA,
    dispatch_v269_tool,
    install_v269_mcp_extensions,
)
from .v270_tools import (
    V270_TOOL_NAMES,
    V270_TOOLS_SCHEMA,
    dispatch_v270_tool,
    install_v270_mcp_extensions,
)
from .v271_tools import (
    V271_TOOL_NAMES,
    V271_TOOLS_SCHEMA,
    dispatch_v271_tool,
    install_v271_mcp_extensions,
)
from .v272_tools import (
    V272_TOOL_NAMES,
    V272_TOOLS_SCHEMA,
    dispatch_v272_tool,
    install_v272_mcp_extensions,
)
from .v273_tools import (
    V273_TOOL_NAMES,
    V273_TOOLS_SCHEMA,
    dispatch_v273_tool,
    install_v273_mcp_extensions,
)
from .v274_tools import (
    V274_TOOL_NAMES,
    V274_TOOLS_SCHEMA,
    dispatch_v274_tool,
    install_v274_mcp_extensions,
)
from .v275_tools import (
    V275_TOOL_NAMES,
    V275_TOOLS_SCHEMA,
    dispatch_v275_tool,
    install_v275_mcp_extensions,
)
from .v276_tools import (
    V276_TOOL_NAMES,
    V276_TOOLS_SCHEMA,
    dispatch_v276_tool,
    install_v276_mcp_extensions,
)
from .v277_tools import (
    V277_TOOL_NAMES,
    V277_TOOLS_SCHEMA,
    dispatch_v277_tool,
    install_v277_mcp_extensions,
)
from .v278_tools import (
    V278_TOOL_NAMES,
    V278_TOOLS_SCHEMA,
    dispatch_v278_tool,
    install_v278_mcp_extensions,
)
from .v279_tools import (
    V279_TOOL_NAMES,
    V279_TOOLS_SCHEMA,
    dispatch_v279_tool,
    install_v279_mcp_extensions,
)
from .v280_tools import (
    V280_TOOL_NAMES,
    V280_TOOLS_SCHEMA,
    dispatch_v280_tool,
    install_v280_mcp_extensions,
)
from .v281_tools import (
    V281_TOOL_NAMES,
    V281_TOOLS_SCHEMA,
    dispatch_v281_tool,
    install_v281_mcp_extensions,
)
from .v282_tools import (
    V282_TOOL_NAMES,
    V282_TOOLS_SCHEMA,
    dispatch_v282_tool,
    install_v282_mcp_extensions,
)
from .v283_tools import (
    V283_TOOL_NAMES,
    V283_TOOLS_SCHEMA,
    dispatch_v283_tool,
    install_v283_mcp_extensions,
)
from .v284_tools import (
    V284_TOOL_NAMES,
    V284_TOOLS_SCHEMA,
    dispatch_v284_tool,
    install_v284_mcp_extensions,
)
from .v285_tools import (
    V285_TOOL_NAMES,
    V285_TOOLS_SCHEMA,
    dispatch_v285_tool,
    install_v285_mcp_extensions,
)

install_shadowtls_vaydns_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_ecosystem_v246_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v247_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v250_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v251_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v252_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v253_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v254_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v255_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v256_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v257_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v258_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v259_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v260_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v261_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v262_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v263_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v264_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v265_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v266_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v267_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v268_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v269_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v270_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v271_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v272_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v273_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v274_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v275_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v276_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v277_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v278_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v279_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v280_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v281_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v282_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v283_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v284_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
from .v286_tools import (
    V286_TOOLS_SCHEMA,
    V286_TOOL_NAMES,
    dispatch_v286_tool,
    install_v286_mcp_extensions,
)
install_v285_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v286_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
from .v287_tools import (
    V287_TOOLS_SCHEMA,
    V287_TOOL_NAMES,
    dispatch_v287_tool,
    install_v287_mcp_extensions,
)
install_v287_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
from .v288_tools import (
    V288_TOOLS_SCHEMA,
    V288_TOOL_NAMES,
    dispatch_v288_tool,
    install_v288_mcp_extensions,
)
install_v288_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
from .v289_tools import (
    V289_TOOLS_SCHEMA,
    V289_TOOL_NAMES,
    dispatch_v289_tool,
    install_v289_mcp_extensions,
)
install_v289_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
from .v290_tools import (
    V290_TOOLS_SCHEMA,
    V290_TOOL_NAMES,
    dispatch_v290_tool,
    install_v290_mcp_extensions,
)
install_v290_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
from .v291_tools import (
    V291_TOOLS_SCHEMA,
    V291_TOOL_NAMES,
    dispatch_v291_tool,
    install_v291_mcp_extensions,
)
install_v291_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
from .v292_tools import (
    V292_TOOLS_SCHEMA,
    V292_TOOL_NAMES,
    dispatch_v292_tool,
    install_v292_mcp_extensions,
)
install_v292_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
from .v293_tools import (
    V293_TOOLS_SCHEMA,
    V293_TOOL_NAMES,
    dispatch_v293_tool,
    install_v293_mcp_extensions,
)
install_v293_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
from .v294_tools import (
    V294_TOOLS_SCHEMA,
    V294_TOOL_NAMES,
    dispatch_v294_tool,
    install_v294_mcp_extensions,
)
from .v295_tools import (
    V295_TOOLS_SCHEMA,
    V295_TOOL_NAMES,
    dispatch_v295_tool,
    install_v295_mcp_extensions,
)
from .v296_tools import (
    V296_TOOLS_SCHEMA,
    V296_TOOL_NAMES,
    dispatch_v296_tool,
    install_v296_mcp_extensions,
)
from .v297_tools import (
    V297_TOOLS_SCHEMA,
    V297_TOOL_NAMES,
    dispatch_v297_tool,
    install_v297_mcp_extensions,
)
from .v298_tools import (
    V298_TOOLS_SCHEMA,
    V298_TOOL_NAMES,
    dispatch_v298_tool,
    install_v298_mcp_extensions,
)
from .v299_tools import (
    V299_TOOLS_SCHEMA,
    V299_TOOL_NAMES,
    dispatch_v299_tool,
    install_v299_mcp_extensions,
)
from .v300_tools import (
    V300_TOOL_NAMES,
    V300_TOOLS_SCHEMA,
    dispatch_v300_tool,
    install_v300_mcp_extensions,
)
from .v310_tools import (
    V310_TOOL_NAMES,
    V310_TOOLS_SCHEMA,
    dispatch_v310_tool,
    install_v310_mcp_extensions,
)
from .v320_tools import (
    V320_TOOL_NAMES,
    V320_TOOLS_SCHEMA,
    dispatch_v320_tool,
    install_v320_mcp_extensions,
)
from .v330_tools import (
    V330_TOOL_NAMES,
    V330_TOOLS_SCHEMA,
    dispatch_v330_tool,
    install_v330_mcp_extensions,
)
from .v340_tools import (
    V340_TOOL_NAMES,
    V340_TOOLS_SCHEMA,
    dispatch_v340_tool,
    install_v340_mcp_extensions,
)
from .v350_tools import (
    V350_TOOL_NAMES,
    V350_TOOLS_SCHEMA,
    dispatch_v350_tool,
    install_v350_mcp_extensions,
)
from .v360_tools import (
    V360_TOOL_NAMES,
    V360_TOOLS_SCHEMA,
    dispatch_v360_tool,
    install_v360_mcp_extensions,
)
from .v370_tools import (
    V370_TOOL_NAMES,
    V370_TOOLS_SCHEMA,
    dispatch_v370_tool,
    install_v370_mcp_extensions,
)
from .v380_tools import (
    V380_TOOL_NAMES,
    V380_TOOLS_SCHEMA,
    dispatch_v380_tool,
    install_v380_mcp_extensions,
)
from .v390_tools import (
    V390_TOOL_NAMES,
    V390_TOOLS_SCHEMA,
    dispatch_v390_tool,
    install_v390_mcp_extensions,
)
from .v400_tools import (
    V400_TOOL_NAMES,
    V400_TOOLS_SCHEMA,
    dispatch_v400_tool,
    install_v400_mcp_extensions,
)
from .v410_tools import (
    V410_TOOL_NAMES,
    V410_TOOLS_SCHEMA,
    dispatch_v410_tool,
    install_v410_mcp_extensions,
)
from .v420_tools import (
    V420_TOOL_NAMES,
    V420_TOOLS_SCHEMA,
    dispatch_v420_tool,
    install_v420_mcp_extensions,
)
from .v430_tools import (
    V430_TOOL_NAMES,
    V430_TOOLS_SCHEMA,
    dispatch_v430_tool,
    install_v430_mcp_extensions,
)
from .v440_tools import (
    V440_TOOL_NAMES,
    V440_TOOLS_SCHEMA,
    dispatch_v440_tool,
    install_v440_mcp_extensions,
)
from .v450_tools import (
    V450_TOOL_NAMES,
    V450_TOOLS_SCHEMA,
    dispatch_v450_tool,
    install_v450_mcp_extensions,
)
from .v460_tools import (
    V460_TOOL_NAMES,
    V460_TOOLS_SCHEMA,
    dispatch_v460_tool,
    install_v460_mcp_extensions,
)
from .v470_tools import (
    V470_TOOL_NAMES,
    V470_TOOLS_SCHEMA,
    dispatch_v470_tool,
    install_v470_mcp_extensions,
)
from .v480_tools import (
    V480_TOOL_NAMES,
    V480_TOOLS_SCHEMA,
    dispatch_v480_tool,
    install_v480_mcp_extensions,
)
from .v490_tools import (
    V490_TOOL_NAMES,
    V490_TOOLS_SCHEMA,
    dispatch_v490_tool,
    install_v490_mcp_extensions,
)
from .v500_tools import (
    V500_TOOL_NAMES,
    V500_TOOLS_SCHEMA,
    dispatch_v500_tool,
    install_v500_mcp_extensions,
)
from .v510_tools import (
    V510_TOOL_NAMES,
    V510_TOOLS_SCHEMA,
    dispatch_v510_tool,
    install_v510_mcp_extensions,
)
from .v520_tools import (
    V520_TOOL_NAMES,
    V520_TOOLS_SCHEMA,
    dispatch_v520_tool,
    install_v520_mcp_extensions,
)
from .v530_tools import (
    V530_TOOL_NAMES,
    V530_TOOLS_SCHEMA,
    dispatch_v530_tool,
    install_v530_mcp_extensions,
)
from .v540_tools import (
    V540_TOOL_NAMES,
    V540_TOOLS_SCHEMA,
    dispatch_v540_tool,
    install_v540_mcp_extensions,
)
from .v550_tools import (
    V550_TOOL_NAMES,
    V550_TOOLS_SCHEMA,
    dispatch_v550_tool,
    install_v550_mcp_extensions,
)
from .v560_tools import (
    V560_TOOL_NAMES,
    V560_TOOLS_SCHEMA,
    dispatch_v560_tool,
    install_v560_mcp_extensions,
)
from .v570_tools import (
    V570_TOOL_NAMES,
    V570_TOOLS_SCHEMA,
    dispatch_v570_tool,
    install_v570_mcp_extensions,
)
from .v580_tools import (
    V580_TOOL_NAMES,
    V580_TOOLS_SCHEMA,
    dispatch_v580_tool,
    install_v580_mcp_extensions,
)
from .v590_tools import (
    V590_TOOL_NAMES,
    V590_TOOLS_SCHEMA,
    dispatch_v590_tool,
    install_v590_mcp_extensions,
)
from .v600_tools import (
    V600_TOOL_NAMES,
    V600_TOOLS_SCHEMA,
    dispatch_v600_tool,
    install_v600_mcp_extensions,
)
from .v610_tools import (
    V610_TOOL_NAMES,
    V610_TOOLS_SCHEMA,
    dispatch_v610_tool,
    install_v610_mcp_extensions,
)
from .v620_tools import (
    V620_TOOL_NAMES,
    V620_TOOLS_SCHEMA,
    dispatch_v620_tool,
    install_v620_mcp_extensions,
)
from .v630_tools import (
    V630_TOOL_NAMES,
    V630_TOOLS_SCHEMA,
    dispatch_v630_tool,
    install_v630_mcp_extensions,
)
from .v640_tools import (
    V640_TOOL_NAMES,
    V640_TOOLS_SCHEMA,
    dispatch_v640_tool,
    install_v640_mcp_extensions,
)
from .v650_tools import (
    V650_TOOL_NAMES,
    V650_TOOLS_SCHEMA,
    dispatch_v650_tool,
    install_v650_mcp_extensions,
)
from .v660_tools import (
    V660_TOOL_NAMES,
    V660_TOOLS_SCHEMA,
    dispatch_v660_tool,
    install_v660_mcp_extensions,
)
install_v294_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v295_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v296_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v297_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v298_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v299_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v300_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v310_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v320_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v330_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v340_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v350_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v360_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v370_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v380_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v390_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v400_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v410_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v420_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v430_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v440_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v450_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v460_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v470_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v480_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v490_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v500_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v510_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v520_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v530_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v540_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v550_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v560_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v570_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v580_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v590_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v600_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v610_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v620_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v630_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v640_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v650_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)
install_v660_mcp_extensions(KDNMCPServer, TOOLS_SCHEMA, AutonomousBlackoutAgent)

__all__ = [
    "SHADOWTLS_VAYDNS_TOOLS_SCHEMA",
    "SHADOWTLS_VAYDNS_TOOL_NAMES",
    "ECOSYSTEM_V246_TOOLS_SCHEMA",
    "ECOSYSTEM_V246_TOOL_NAMES",
    "V247_TOOLS_SCHEMA",
    "V247_TOOL_NAMES",
    "V250_TOOLS_SCHEMA",
    "V250_TOOL_NAMES",
    "V251_TOOLS_SCHEMA",
    "V251_TOOL_NAMES",
    "V252_TOOLS_SCHEMA",
    "V252_TOOL_NAMES",
    "V253_TOOLS_SCHEMA",
    "V253_TOOL_NAMES",
    "V254_TOOLS_SCHEMA",
    "V254_TOOL_NAMES",
    "V255_TOOLS_SCHEMA",
    "V255_TOOL_NAMES",
    "V256_TOOLS_SCHEMA",
    "V256_TOOL_NAMES",
    "V257_TOOLS_SCHEMA",
    "V257_TOOL_NAMES",
    "V258_TOOLS_SCHEMA",
    "V258_TOOL_NAMES",
    "V259_TOOLS_SCHEMA",
    "V259_TOOL_NAMES",
    "V260_TOOLS_SCHEMA",
    "V260_TOOL_NAMES",
    "V261_TOOLS_SCHEMA",
    "V261_TOOL_NAMES",
    "V262_TOOLS_SCHEMA",
    "V262_TOOL_NAMES",
    "V263_TOOLS_SCHEMA",
    "V263_TOOL_NAMES",
    "V264_TOOLS_SCHEMA",
    "V264_TOOL_NAMES",
    "V265_TOOLS_SCHEMA",
    "V265_TOOL_NAMES",
    "V266_TOOLS_SCHEMA",
    "V266_TOOL_NAMES",
    "V267_TOOLS_SCHEMA",
    "V267_TOOL_NAMES",
    "V268_TOOLS_SCHEMA",
    "V268_TOOL_NAMES",
    "TRIAGE_PRESETS",
    "TRIAGE_SCHEMA_VERSION",
    "AlertStormCorrelator",
    "AutonomousBlackoutAgent",
    "KDNMCPServer",
    "PlaybookCompiler",
    "PlaybookExecutor",
    "PlaybookStep",
    "RecoveryPlaybook",
    "TOOLS_SCHEMA",
    "TriageDiagnosis",
    "build_os_rollback_plan",
    "dispatch_agent_tool_call",
    "dispatch_shadowtls_vaydns_tool",
    "dispatch_ecosystem_v246_tool",
    "dispatch_v247_tool",
    "dispatch_v250_tool",
    "dispatch_v251_tool",
    "dispatch_v252_tool",
    "dispatch_v253_tool",
    "dispatch_v254_tool",
    "dispatch_v255_tool",
    "dispatch_v256_tool",
    "dispatch_v257_tool",
    "dispatch_v258_tool",
    "dispatch_v259_tool",
    "dispatch_v260_tool",
    "dispatch_v261_tool",
    "dispatch_v262_tool",
    "dispatch_v263_tool",
    "dispatch_v264_tool",
    "dispatch_v265_tool",
    "dispatch_v266_tool",
    "dispatch_v267_tool",
    "dispatch_v268_tool",
    "dispatch_v269_tool",
    "dispatch_v270_tool",
    "dispatch_v271_tool",
    "dispatch_v272_tool",
    "dispatch_v273_tool",
    "V273_TOOL_NAMES",
    "V273_TOOLS_SCHEMA",
    "install_v273_mcp_extensions",
    "dispatch_v274_tool",
    "V274_TOOL_NAMES",
    "V274_TOOLS_SCHEMA",
    "install_v274_mcp_extensions",
    "dispatch_v275_tool",
    "V275_TOOL_NAMES",
    "V275_TOOLS_SCHEMA",
    "install_v275_mcp_extensions",
    "dispatch_v276_tool",
    "V276_TOOL_NAMES",
    "V276_TOOLS_SCHEMA",
    "install_v276_mcp_extensions",
    "dispatch_v277_tool",
    "V277_TOOL_NAMES",
    "V277_TOOLS_SCHEMA",
    "install_v277_mcp_extensions",
    "dispatch_v278_tool",
    "V278_TOOL_NAMES",
    "V278_TOOLS_SCHEMA",
    "install_v278_mcp_extensions",
    "dispatch_v279_tool",
    "V279_TOOL_NAMES",
    "V279_TOOLS_SCHEMA",
    "install_v279_mcp_extensions",
    "dispatch_v280_tool",
    "V280_TOOL_NAMES",
    "V280_TOOLS_SCHEMA",
    "install_v280_mcp_extensions",
    "dispatch_v281_tool",
    "V281_TOOL_NAMES",
    "V281_TOOLS_SCHEMA",
    "install_v281_mcp_extensions",
    "dispatch_v282_tool",
    "V282_TOOL_NAMES",
    "V282_TOOLS_SCHEMA",
    "install_v282_mcp_extensions",
    "dispatch_v283_tool",
    "V283_TOOL_NAMES",
    "V283_TOOLS_SCHEMA",
    "install_v283_mcp_extensions",
    "V284_TOOL_NAMES",
    "V284_TOOLS_SCHEMA",
    "dispatch_v284_tool",
    "install_v284_mcp_extensions",
    "V285_TOOL_NAMES",
    "V285_TOOLS_SCHEMA",
    "dispatch_v285_tool",
    "install_v285_mcp_extensions",
    "V286_TOOLS_SCHEMA",
    "V286_TOOL_NAMES",
    "dispatch_v286_tool",
    "install_v286_mcp_extensions",
    "V287_TOOLS_SCHEMA",
    "V287_TOOL_NAMES",
    "dispatch_v287_tool",
    "install_v287_mcp_extensions",
    "V288_TOOLS_SCHEMA",
    "V288_TOOL_NAMES",
    "dispatch_v288_tool",
    "install_v288_mcp_extensions",
    "V289_TOOLS_SCHEMA",
    "V289_TOOL_NAMES",
    "dispatch_v289_tool",
    "install_v289_mcp_extensions",
    "V290_TOOLS_SCHEMA",
    "V290_TOOL_NAMES",
    "dispatch_v290_tool",
    "install_v290_mcp_extensions",
    "V291_TOOLS_SCHEMA",
    "V291_TOOL_NAMES",
    "dispatch_v291_tool",
    "install_v291_mcp_extensions",
    "V292_TOOLS_SCHEMA",
    "V292_TOOL_NAMES",
    "dispatch_v292_tool",
    "install_v292_mcp_extensions",
    "V293_TOOLS_SCHEMA",
    "V293_TOOL_NAMES",
    "dispatch_v293_tool",
    "install_v293_mcp_extensions",
    "V294_TOOLS_SCHEMA",
    "V294_TOOL_NAMES",
    "dispatch_v294_tool",
    "install_v294_mcp_extensions",
    "V295_TOOLS_SCHEMA",
    "V295_TOOL_NAMES",
    "dispatch_v295_tool",
    "install_v295_mcp_extensions",
    "V296_TOOLS_SCHEMA",
    "V296_TOOL_NAMES",
    "dispatch_v296_tool",
    "install_v296_mcp_extensions",
    "V297_TOOLS_SCHEMA",
    "V297_TOOL_NAMES",
    "dispatch_v297_tool",
    "install_v297_mcp_extensions",
    "V298_TOOLS_SCHEMA",
    "V298_TOOL_NAMES",
    "dispatch_v298_tool",
    "install_v298_mcp_extensions",
    "V299_TOOLS_SCHEMA",
    "V299_TOOL_NAMES",
    "dispatch_v299_tool",
    "install_v299_mcp_extensions",
    "V300_TOOL_NAMES",
    "V300_TOOLS_SCHEMA",
    "dispatch_v300_tool",
    "install_v300_mcp_extensions",
    "V310_TOOL_NAMES",
    "V310_TOOLS_SCHEMA",
    "dispatch_v310_tool",
    "install_v310_mcp_extensions",
    "V320_TOOL_NAMES",
    "V320_TOOLS_SCHEMA",
    "dispatch_v320_tool",
    "install_v320_mcp_extensions",
    "V330_TOOL_NAMES",
    "V330_TOOLS_SCHEMA",
    "dispatch_v330_tool",
    "install_v330_mcp_extensions",
    "V340_TOOL_NAMES",
    "V340_TOOLS_SCHEMA",
    "dispatch_v340_tool",
    "install_v340_mcp_extensions",
    "V350_TOOL_NAMES",
    "V350_TOOLS_SCHEMA",
    "dispatch_v350_tool",
    "install_v350_mcp_extensions",
    "V360_TOOL_NAMES",
    "V360_TOOLS_SCHEMA",
    "dispatch_v360_tool",
    "install_v360_mcp_extensions",
    "V370_TOOL_NAMES",
    "V370_TOOLS_SCHEMA",
    "dispatch_v370_tool",
    "install_v370_mcp_extensions",
    "V380_TOOL_NAMES",
    "V380_TOOLS_SCHEMA",
    "dispatch_v380_tool",
    "install_v380_mcp_extensions",
    "V390_TOOL_NAMES",
    "V390_TOOLS_SCHEMA",
    "dispatch_v390_tool",
    "install_v390_mcp_extensions",
    "V400_TOOL_NAMES",
    "V400_TOOLS_SCHEMA",
    "dispatch_v400_tool",
    "install_v400_mcp_extensions",
    "V410_TOOL_NAMES",
    "V410_TOOLS_SCHEMA",
    "dispatch_v410_tool",
    "install_v410_mcp_extensions",
    "V420_TOOL_NAMES",
    "V420_TOOLS_SCHEMA",
    "dispatch_v420_tool",
    "install_v420_mcp_extensions",
    "V430_TOOL_NAMES",
    "V430_TOOLS_SCHEMA",
    "dispatch_v430_tool",
    "install_v430_mcp_extensions",
    "V440_TOOL_NAMES",
    "V440_TOOLS_SCHEMA",
    "dispatch_v440_tool",
    "install_v440_mcp_extensions",
    "V450_TOOL_NAMES",
    "V450_TOOLS_SCHEMA",
    "dispatch_v450_tool",
    "install_v450_mcp_extensions",
    "V460_TOOL_NAMES",
    "V460_TOOLS_SCHEMA",
    "dispatch_v460_tool",
    "install_v460_mcp_extensions",
    "V470_TOOL_NAMES",
    "V470_TOOLS_SCHEMA",
    "dispatch_v470_tool",
    "install_v470_mcp_extensions",
    "V480_TOOL_NAMES",
    "V480_TOOLS_SCHEMA",
    "dispatch_v480_tool",
    "install_v480_mcp_extensions",
    "V490_TOOL_NAMES",
    "V490_TOOLS_SCHEMA",
    "dispatch_v490_tool",
    "install_v490_mcp_extensions",
    "V500_TOOL_NAMES",
    "V500_TOOLS_SCHEMA",
    "dispatch_v500_tool",
    "install_v500_mcp_extensions",
    "V510_TOOL_NAMES",
    "V510_TOOLS_SCHEMA",
    "dispatch_v510_tool",
    "install_v510_mcp_extensions",
    "V520_TOOL_NAMES",
    "V520_TOOLS_SCHEMA",
    "dispatch_v520_tool",
    "install_v520_mcp_extensions",
    "V530_TOOL_NAMES",
    "V530_TOOLS_SCHEMA",
    "dispatch_v530_tool",
    "install_v530_mcp_extensions",
    "V540_TOOL_NAMES",
    "V540_TOOLS_SCHEMA",
    "dispatch_v540_tool",
    "install_v540_mcp_extensions",
    "V550_TOOL_NAMES",
    "V550_TOOLS_SCHEMA",
    "dispatch_v550_tool",
    "install_v550_mcp_extensions",
    "V560_TOOL_NAMES",
    "V560_TOOLS_SCHEMA",
    "dispatch_v560_tool",
    "install_v560_mcp_extensions",
    "V570_TOOL_NAMES",
    "V570_TOOLS_SCHEMA",
    "dispatch_v570_tool",
    "install_v570_mcp_extensions",
    "V580_TOOL_NAMES",
    "V580_TOOLS_SCHEMA",
    "dispatch_v580_tool",
    "install_v580_mcp_extensions",
    "V590_TOOL_NAMES",
    "V590_TOOLS_SCHEMA",
    "dispatch_v590_tool",
    "install_v590_mcp_extensions",
    "V600_TOOL_NAMES",
    "V600_TOOLS_SCHEMA",
    "dispatch_v600_tool",
    "install_v600_mcp_extensions",
    "V610_TOOL_NAMES",
    "V610_TOOLS_SCHEMA",
    "dispatch_v610_tool",
    "install_v610_mcp_extensions",
    "V620_TOOL_NAMES",
    "V620_TOOLS_SCHEMA",
    "dispatch_v620_tool",
    "install_v620_mcp_extensions",
    "V630_TOOL_NAMES",
    "V630_TOOLS_SCHEMA",
    "dispatch_v630_tool",
    "install_v630_mcp_extensions",
    "V640_TOOL_NAMES",
    "V640_TOOLS_SCHEMA",
    "dispatch_v640_tool",
    "install_v640_mcp_extensions",
    "V650_TOOL_NAMES",
    "V650_TOOLS_SCHEMA",
    "dispatch_v650_tool",
    "install_v650_mcp_extensions",
    "V660_TOOL_NAMES",
    "V660_TOOLS_SCHEMA",
    "dispatch_v660_tool",
    "install_v660_mcp_extensions",
    "export_ollama_tool_schemas",
    "export_openai_tool_schemas",
    "generate_triage_timeline",
    "install_shadowtls_vaydns_mcp_extensions",
    "install_ecosystem_v246_mcp_extensions",
    "install_v247_mcp_extensions",
    "install_v250_mcp_extensions",
    "install_v251_mcp_extensions",
    "install_v252_mcp_extensions",
    "install_v253_mcp_extensions",
    "install_v254_mcp_extensions",
    "run_live_triage_playbook_test",
    "run_triage_compile",
    "seal_playbook",
    "verify_playbook_signature",
]
