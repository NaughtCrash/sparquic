pragma SPARK_Mode (On);

with Sparquic.Connection;    use Sparquic.Connection;
with Sparquic.Server_Engine; use Sparquic.Server_Engine;

--  Library-level static BSS storage for sharded QUIC server engines (zero heap allocation).
--  Disjoint per-worker variables allow GNATprove's Jorvik concurrency analyzer to prove
--  100% task-exclusive ownership across Worker 1 (Main) and Workers 2..4 with zero locks:
--    * Stream_Buf_Pool payloads : 4 x 25.0625 MiB = 100.25 MiB
--    * HS_Pool_State            : 4 x 1,024 in-flight handshake/retransmit slots (~96 MiB)
--    * Conns_1..4               : 4 x 16,896 = 67,584 max QUIC_Connection slots (ZFOD .bss < 2 GiB)
--
--  Ownership model (checked by GNATprove flow analysis via Global contracts, not by
--  contracts in this package):
--    * Worker 1 (environment task, Sparquic.Worker_Pool.Run_Multi_Worker): Shard_1, Conns_1
--    * Library-level task Worker_N (N = 2 .. 4):                           Shard_N, Conns_N
--  No variable below is referenced by more than one task; cross-task traffic flows only
--  through the protected objects in Sparquic.Worker_Pool (Pool_State).
--
--  Initialization model: these objects are deliberately NOT default-initialized in Ada so
--  the multi-hundred-MiB footprint stays demand-zero (ZFOD) .bss.  Every shard is
--  explicitly initialized by Init_Worker_Shard before use, and only the active prefix
--  1 .. Table.High_Water of Conns_N is ever read.  Zero-filled first-touch pages and
--  tail page reclamation (madvise) are OS assumptions documented in Sparquic.OS_FFI.
package Sparquic.Server_State with
  SPARK_Mode => On
is
   Shard_1 : Shard_State;
   Shard_2 : Shard_State;
   Shard_3 : Shard_State;
   Shard_4 : Shard_State;

   Conns_1 : Conn_Array;
   Conns_2 : Conn_Array;
   Conns_3 : Conn_Array;
   Conns_4 : Conn_Array;
end Sparquic.Server_State;
