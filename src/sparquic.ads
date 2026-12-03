pragma SPARK_Mode (On);

--  Root pure namespace package for Sparquic.
--
--  Architectural role:
--    * Anchors two strictly separated protocol layers under a common hierarchy:
--        1. Base verified UDP echo/control layer (Sparquic.Packet,
--           Sparquic.Session, Sparquic.Client, Sparquic.Server).
--        2. QUIC v1 / v2 + TLS 1.3 + QPACK + HTTP/3 layer (Sparquic.Protocol_Config,
--           Sparquic.VarInt, Sparquic.Header, Sparquic.Frame, Sparquic.Crypto,
--           Sparquic.TLS13, Sparquic.QPACK, Sparquic.HTTP3, Sparquic.Stream,
--           Sparquic.Recovery, Sparquic.Connection, Sparquic.Server_Engine, etc.)
--           over the thin native OS/crypto boundary (Sparquic.OS_FFI,
--           Sparquic.HW_Crypto).
--    * Carries aspect Pure so all pure child packages can elaborate without
--      runtime state or side effects.
package Sparquic with
  Pure
is
end Sparquic;
