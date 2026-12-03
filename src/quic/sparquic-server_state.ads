pragma SPARK_Mode (On);

with Sparquic.Connection;    use Sparquic.Connection;
with Sparquic.Server_Engine; use Sparquic.Server_Engine;

--  Library-level static BSS storage for sharded QUIC server engines (zero heap allocation).
--  Disjoint per-worker variables allow GNATprove's Jorvik concurrency analyzer to prove
--  100% task-exclusive ownership across Worker 1 (Main) and Workers 2..4 with zero locks:
--    * Stream_Buf_Pool payloads : 4 x 25.0625 MiB = 100.25 MiB
--    * HS_Pool_State            : 4 x 1,024 in-flight handshake/retransmit slots (~96 MiB)
--    * Conns_1..4               : 4 x 16,384 = 65,536 max QUIC_Connection slots (ZFOD .bss)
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
