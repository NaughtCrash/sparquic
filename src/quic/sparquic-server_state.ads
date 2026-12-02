pragma SPARK_Mode (On);

with Sparquic.AES_GCM;
with Sparquic.Connection;    use Sparquic.Connection;
with Sparquic.Server_Engine; use Sparquic.Server_Engine;

--  Library-level static BSS storage for sharded QUIC server engines (zero heap allocation).
--  Reserved capacity across Max_Workers = 4 shards (demand-paged physical RSS):
--    * Stream_Buf_Pool payloads : 4 x 25.0625 MiB = 100.25 MiB (2,560 x 4.5 KiB + 192 x 68 KiB TX, 16 x 68 KiB RX/shard)
--    * HS_Pool_State            : 4 x 1,024 in-flight handshake/retransmit slots (~96 MiB Relaxed_Initialization BSS)
--    * Shard_Conns              : 4 x 16,384 = 65,536 max QUIC_Connection slots (default soft cap 10,240/shard)
package Sparquic.Server_State with
  Elaborate_Body,
  Initializes => (Shards, Shard_Conns, Ticket_Key_0RTT)
is
   type Shard_Array      is array (Worker_Index) of Shard_State;
   type Shard_Conn_Array is array (Worker_Index) of Conn_Array;
   Shards          : Shard_Array;
   Shard_Conns     : Shard_Conn_Array;
   Ticket_Key_0RTT : Sparquic.AES_GCM.AES128_Key := [others => 0];
end Sparquic.Server_State;
