pragma SPARK_Mode (On);

with Sparquic.App_Config;    use Sparquic.App_Config;
with Sparquic.Connection;    use Sparquic.Connection;
with Sparquic.Transport;     use Sparquic.Transport;
with Sparquic.Server_Engine; use Sparquic.Server_Engine;

--  SPARK-verified contract for multi-core sharded QUIC worker execution.
--  Each worker task exclusively owns one disjoint Shard_State in Server_State.Shards.
package Sparquic.Worker_Pool is

   procedure Maybe_Reclaim_Shard_Tail
     (S     : in out Shard_State;
      Conns : in out Conn_Array)
   with
     Global => (In_Out => Network),
     Pre    => Is_Valid_Shard (S),
     Post   => Is_Valid_Shard (S);

   procedure Run_Multi_Worker
     (Num_Workers     : Worker_Index;
      Cfg             : Server_Shared_Config;
      Poll_Timeout_Ms : Natural;
      Total_Metrics   : out Server_Metrics)
   with
     Global => (In_Out => Network),
     Pre    => Num_Workers > 1
       and then Is_Valid_Server_Config (Cfg.App_Cfg)
       and then Cfg.TLS_Cfg.Cert_Len > 0
       and then Cfg.TLS_Cfg.Cert_Len <= App_Max_Cert_Size;

end Sparquic.Worker_Pool;
