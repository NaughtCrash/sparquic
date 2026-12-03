pragma SPARK_Mode (On);

with Sparquic.App_Config;    use Sparquic.App_Config;
with Sparquic.Connection;    use Sparquic.Connection;
with Sparquic.OS_FFI;        use Sparquic.OS_FFI;
with Sparquic.Server_Engine; use Sparquic.Server_Engine;
with Sparquic.Server_State;  use Sparquic.Server_State;

pragma Elaborate_All (Sparquic.Connection);
pragma Elaborate_All (Sparquic.OS_FFI);

--  100% SPARK_Mode (On) Jorvik multi-core sharded QUIC worker pool.
--  * Protected batched mailboxes (Inbound_Ring_1..4), worker lifecycle barriers
--    (Ctrl_2..4), and generation-counted config broadcast (Shared_Config_Box).
--  * Zero-lock hot packet path: Worker 1 owns (Shard_1, Conns_1) and library-level
--    Jorvik tasks Worker_2..4 exclusively own (Shard_2..4, Conns_2..4).
package Sparquic.Worker_Pool with
  Abstract_State => (Pool_State with Synchronous),
  Initializes    => Pool_State
is

   procedure Init_Worker_Shard
     (S     : out Shard_State;
      Conns : out Conn_Array;
      ID    : Worker_Index;
      Count : Worker_Index)
   with
     Global => null,
     Post   => Is_Valid_Shard (S)
       and then S.Table.High_Water = 0
       and then S.Table.Active_Count = 0
       and then S.Shard_ID = ID
       and then S.Shard_Count = Count
       and then not S.Reject_New_Conns
       and then S.Metrics = Zero_Metrics;

   --  Demand-paged tail reclamation: only the high-water mark may shrink; active
   --  connection accounting is never altered (OS page reclamation itself is a native
   --  assumption documented in Sparquic.OS_FFI).
   procedure Maybe_Reclaim_Shard_Tail
     (S     : in out Shard_State;
      Conns : in out Conn_Array)
   with
     Global => (In_Out => Network),
     Pre    => Is_Valid_Shard (S),
     Post   => Is_Valid_Shard (S)
       and then S.Table.High_Water <= S.Table.High_Water'Old
       and then S.Table.Active_Count = S.Table.Active_Count'Old
       and then S.Table.Count = S.Table.Count'Old;

   procedure Run_Multi_Worker
     (Num_Workers     : Worker_Index;
      Cfg             : Server_Shared_Config;
      Poll_Timeout_Ms : Natural;
      Total_Metrics   : out Server_Metrics)
   with
     Global =>
       (In_Out => (Network, Pool_State),
        Output => (Shard_1, Conns_1)),
     Pre    => Num_Workers > 1
       and then Is_Valid_Server_Config (Cfg.App_Cfg)
       and then Cfg.TLS_Cfg.Cert_Len > 0
       and then Cfg.TLS_Cfg.Cert_Len <= App_Max_Cert_Size;

end Sparquic.Worker_Pool;
