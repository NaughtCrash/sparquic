pragma SPARK_Mode (Off);

with Ada.Text_IO;
with Interfaces;            use Interfaces;
with Interfaces.C;          use type Interfaces.C.size_t;
with System;
with Sparquic.Types;        use Sparquic.Types;
with Sparquic.Server_State; use Sparquic.Server_State;

package body Sparquic.Worker_Pool is

   --  Compact 256-slot SPSC rings per worker (~1.59 MiB total BSS; saves 4.8 MiB vs 1024).
   --  * On macOS/BSD: Main thread (Worker 1) fans out Shards 2..N FIRST + wakes sleeping
   --    workers via lock-free kqueue(EVFILT_USER), then runs Shard 1 zero-copy in parallel!
   --  * On Linux: Each worker owns a kernel SO_REUSEPORT RX+TX+epoll socket and partitions
   --    Rings(Dst)((Src-1)*64 .. Src*64-1) into 4 lock-free 64-slot SPSC migration channels.
   Queue_Capacity : constant := 256;
   Queue_Mask     : constant Unsigned_32 := Queue_Capacity - 1;
   Mig_Capacity   : constant := 64;
   Mig_Mask       : constant Unsigned_32 := Mig_Capacity - 1;

   type Atomic_U32 is new Unsigned_32 with Atomic;
   type Pad_Bytes is array (1 .. 124) of Unsigned_8;

   --  128-byte cache-line padded atomic slots eliminate Apple Silicon cross-core false sharing.
   type Padded_U32 is record
      Val : Atomic_U32 := 0;
      Pad : Pad_Bytes := [others => 0];
   end record;

   type Flat_Ring_Item is record
      From     : Flat_Endpoint;
      Pkt_Len  : Datagram_Length;
      Pkt_Data : Datagram_Buffer;
      Rx_ECN   : ECN_Codepoint;
   end record;

   type Ring_Slot_Array is
     array (Natural range 0 .. Queue_Capacity - 1) of Flat_Ring_Item;
   type Shard_Ring_Array is array (Worker_Index) of Ring_Slot_Array;

   Rings      : Shard_Ring_Array;
   Head_Arr   : array (Worker_Index) of Padded_U32;
   Tail_Arr   : array (Worker_Index) of Padded_U32;
   Head_M     : array (Worker_Index, Worker_Index) of Padded_U32;
   Tail_M     : array (Worker_Index, Worker_Index) of Padded_U32;
   Sleep_Arr     : array (Worker_Index) of Padded_U32;
   Drain_Arr     : array (Worker_Index) of Padded_U32;
   Drain_Ack_Arr : array (Worker_Index) of Padded_U32;
   Sess_Arr      : array (Worker_Index) of Padded_U32;
   Stop_Arr      : array (Worker_Index) of Padded_U32;
   Reader_Cfg    : array (Worker_Index) of Padded_U32;
   Active_Cfg    : Atomic_U32 := 0;

   Cfg_Pool_Size : constant := 8;
   Cfg_Mask      : constant Unsigned_32 := Cfg_Pool_Size - 1;

   procedure Memory_Fence
   with Import, Convention => Intrinsic, External_Name => "__sync_synchronize";

   procedure CPU_Relax
   with Import, Convention => C, External_Name => "quic_cpu_relax";

   procedure C_Reclaim_Zero_Pages
     (Ptr      : System.Address;
      Byte_Len : Interfaces.C.size_t)
   with Import, Convention => C, External_Name => "quic_reclaim_zero_pages";

   procedure C_Install_Signals (Reset_Flags : Interfaces.C.int)
   with Import, Convention => C, External_Name => "quic_install_signals";

   procedure Maybe_Reclaim_Shard_Tail
     (S     : in out Shard_State;
      Conns : in out Conn_Array)
   is
      Old_HW : Conn_Count;
      New_HW : Conn_Count;
   begin
      if S.Table.High_Water >= 64
        and then S.Table.Active_Count * 2 <= S.Table.High_Water
      then
         Prepare_Tail_Shrink (S.Table, Old_HW, New_HW);
         if Old_HW > New_HW then
            declare
               First_Unused : constant Conn_Index := Conn_Index (New_HW + 1);
               Slot_Bytes   : constant Interfaces.C.size_t :=
                 Interfaces.C.size_t (Conn_Array'Component_Size / 8);
               Reclaim_Len  : constant Interfaces.C.size_t :=
                 Interfaces.C.size_t (Old_HW - New_HW) * Slot_Bytes;
            begin
               C_Reclaim_Zero_Pages
                 (Conns (First_Unused)'Address, Reclaim_Len);
            end;
         end if;
      end if;
   end Maybe_Reclaim_Shard_Tail;

   procedure Run_Multi_Worker
     (Num_Workers     : Worker_Index;
      Cfg             : Server_Shared_Config;
      Poll_Timeout_Ms : Natural;
      Total_Metrics   : out Server_Metrics)
   is
      Kernel_LB : constant Boolean := Has_Kernel_Reuseport_LB;
      Cfg_Slots : array (Natural range 0 .. Cfg_Pool_Size - 1) of Server_Shared_Config :=
        [others => Cfg];

      function Acquire_Cfg_Slot (My_ID : Worker_Index) return Natural is
         S1 : Unsigned_32 := Unsigned_32 (Active_Cfg) and Cfg_Mask;
      begin
         loop
            Reader_Cfg (My_ID).Val := Atomic_U32 (S1 + 1);
            Memory_Fence;
            declare
               S2 : constant Unsigned_32 := Unsigned_32 (Active_Cfg) and Cfg_Mask;
            begin
               if S1 = S2 then
                  return Natural (S1);
               end if;
               S1 := S2;
            end;
         end loop;
      end Acquire_Cfg_Slot;

      procedure Release_Cfg_Slot (My_ID : Worker_Index) is
      begin
         Memory_Fence;
         Reader_Cfg (My_ID).Val := 0;
      end Release_Cfg_Slot;

      procedure Run_Reuseport_Step
        (My_ID   : Worker_Index;
         Rx_Buf  : in out RX_Batch_Array;
         Wait_Ms : Natural)
      is
         Has_Ev   : Boolean;
         Rx_Cnt   : RX_Batch_Count;
         St       : Status_Code;
         Now_Ms   : U64;
         Cur_Slot : Natural;
         Has_Tag  : Boolean;
         Tgt      : Worker_Index;
      begin
         Wait_Readable
           (Timeout_Ms => Wait_Ms, Readable => Has_Ev, Status => St);
         Monotonic_Time_Ms (Now_Ms);
         Cur_Slot := Acquire_Cfg_Slot (My_ID);

         for Src in 1 .. Num_Workers loop
            if Src /= My_ID then
               declare
                  H : Unsigned_32 := Unsigned_32 (Head_M (My_ID, Src).Val);
                  T : constant Unsigned_32 :=
                    Unsigned_32 (Tail_M (My_ID, Src).Val);
               begin
                  if H /= T then
                     Memory_Fence;
                     while H /= T loop
                        declare
                           Idx : constant Natural :=
                             (Src - 1)
                             * Mig_Capacity
                             + Natural (H and Mig_Mask);
                           Pkt_Copy : Datagram;
                        begin
                           if Rings (My_ID) (Idx).Pkt_Len >= 10 then
                              Pkt_Copy.Length := Rings (My_ID) (Idx).Pkt_Len;
                              Pkt_Copy.Data (1 .. Pkt_Copy.Length) :=
                                Rings (My_ID) (Idx).Pkt_Data (1 .. Pkt_Copy.Length);
                              Handle_Datagram
                                (Shards (My_ID),
                                 Shard_Conns (My_ID),
                                 Cfg_Slots (Cur_Slot),
                                 To_Endpoint (Rings (My_ID) (Idx).From),
                                 Pkt_Copy,
                                 Now_Ms,
                                 Rings (My_ID) (Idx).Rx_ECN);
                           end if;
                        end;
                        H := H + 1;
                     end loop;
                     Memory_Fence;
                     Head_M (My_ID, Src).Val := Atomic_U32 (H);
                  end if;
               end;
            end if;
         end loop;

         if Has_Ev and then St = Ok then
            for Round in 1 .. 4 loop
               Receive_Batch_ECN (Rx_Buf, Rx_Cnt, St);
               exit when St /= Ok or else Rx_Cnt = 0;
               declare
                  Mig_Touched : array (Worker_Index) of Boolean := [others => False];
               begin
                  for I in 1 .. Rx_Cnt loop
                     if Rx_Buf (I).Pkt.Length >= 10 then
                        Check_Shard_Tag_Packet
                          (Rx_Buf (I).Pkt, Num_Workers, Tgt, Has_Tag);
                        if not Has_Tag or else Tgt = My_ID then
                           Handle_Datagram
                             (Shards (My_ID),
                              Shard_Conns (My_ID),
                              Cfg_Slots (Cur_Slot),
                              Rx_Buf (I).From,
                              Rx_Buf (I).Pkt,
                              Now_Ms,
                              Rx_Buf (I).Rx_ECN);
                        else
                           declare
                              T : constant Unsigned_32 :=
                                Unsigned_32 (Tail_M (Tgt, My_ID).Val);
                              H : constant Unsigned_32 :=
                                Unsigned_32 (Head_M (Tgt, My_ID).Val);
                           begin
                              if T - H < Mig_Capacity then
                                 declare
                                    Idx : constant Natural :=
                                      (My_ID - 1)
                                      * Mig_Capacity
                                      + Natural (T and Mig_Mask);
                                    Len : constant Natural :=
                                      Rx_Buf (I).Pkt.Length;
                                 begin
                                    Rings (Tgt) (Idx).From :=
                                      From_Endpoint (Rx_Buf (I).From);
                                    Rings (Tgt) (Idx).Rx_ECN := Rx_Buf (I).Rx_ECN;
                                    Rings (Tgt) (Idx).Pkt_Len := Len;
                                    Rings (Tgt) (Idx).Pkt_Data (1 .. Len) :=
                                      Rx_Buf (I).Pkt.Data (1 .. Len);
                                 end;
                                 Memory_Fence;
                                 Tail_M (Tgt, My_ID).Val := Atomic_U32 (T + 1);
                                 Mig_Touched (Tgt) := True;
                              end if;
                           end;
                        end if;
                     end if;
                  end loop;
                  for W in 1 .. Num_Workers loop
                     if Mig_Touched (W) then
                        Unpark_Worker (W);
                     end if;
                  end loop;
               end;
               if Shards (My_ID).Dirty_Count > 0
                 or else Shards (My_ID).Pending_TX > 0
               then
                  Flush_Dirty (Shards (My_ID), Shard_Conns (My_ID), Now_Ms);
               end if;
               exit when Rx_Cnt < Max_RX_Batch;
            end loop;
         end if;

         if Shards (My_ID).Dirty_Count > 0
           or else Shards (My_ID).Pending_TX > 0
         then
            Flush_Dirty (Shards (My_ID), Shard_Conns (My_ID), Now_Ms);
         end if;

         if Now_Ms /= Shards (My_ID).Last_Tick_Ms then
            Tick_Connections
              (Shards (My_ID),
               Shard_Conns (My_ID),
               Now_Ms,
               Cfg_Slots (Cur_Slot).App_Cfg);
            Maybe_Reclaim_Shard_Tail (Shards (My_ID), Shard_Conns (My_ID));
         end if;
         Release_Cfg_Slot (My_ID);
      end Run_Reuseport_Step;

      task type Worker_Task is
         pragma Storage_Size (16 * 1024 * 1024);
         entry Start (ID : Worker_Index; Run : Boolean);
         entry Join;
      end Worker_Task;

      task body Worker_Task is
         My_ID       : Worker_Index := 2;
         Active_Run  : Boolean := False;
         Goaway_Sent : Boolean := False;
         Now_Ms      : U64;
         H           : Unsigned_32;
         T           : Unsigned_32;
         Batch_N     : Natural;
         Spin        : Natural := 0;
         Pkt_Scratch : Datagram;
      begin
         accept Start (ID : Worker_Index; Run : Boolean) do
            My_ID := ID;
            Active_Run := Run;
         end Start;

         if Active_Run then
            Activate_Worker_Socket (My_ID);

            if Kernel_LB then
               declare
                  Local_Rx : RX_Batch_Array := [others => Empty_RX_Batch_Item];
               begin
                  while Stop_Arr (My_ID).Val = 0 loop
                     if not Goaway_Sent and then Drain_Arr (My_ID).Val /= 0 then
                        Monotonic_Time_Ms (Now_Ms);
                        Send_Shutdown_Goaway (Shards (My_ID), Shard_Conns (My_ID), Now_Ms);
                        Sess_Arr (My_ID).Val :=
                          (if Has_Active_Sessions (Shards (My_ID), Shard_Conns (My_ID))
                           then 1 else 0);
                        Memory_Fence;
                        Drain_Ack_Arr (My_ID).Val := 1;
                        Goaway_Sent := True;
                     end if;
                     Run_Reuseport_Step
                       (My_ID,
                        Local_Rx,
                        (if Shards (My_ID).Table.Active_Count > 0
                         or else Drain_Arr (My_ID).Val /= 0
                         then 2
                         else 250));
                     Sess_Arr (My_ID).Val :=
                       (if Has_Active_Sessions (Shards (My_ID), Shard_Conns (My_ID))
                        then 1 else 0);
                  end loop;
               end;
            else
               loop
                  if not Goaway_Sent and then Drain_Arr (My_ID).Val /= 0 then
                     Monotonic_Time_Ms (Now_Ms);
                     Send_Shutdown_Goaway (Shards (My_ID), Shard_Conns (My_ID), Now_Ms);
                     Sess_Arr (My_ID).Val :=
                       (if Has_Active_Sessions (Shards (My_ID), Shard_Conns (My_ID))
                        then 1 else 0);
                     Memory_Fence;
                     Drain_Ack_Arr (My_ID).Val := 1;
                     Goaway_Sent := True;
                  end if;

                  H := Unsigned_32 (Head_Arr (My_ID).Val);
                  T := Unsigned_32 (Tail_Arr (My_ID).Val);
                  if H /= T then
                     Memory_Fence;
                     Spin := 0;
                     Monotonic_Time_Ms (Now_Ms);
                     declare
                        Cur_Slot : constant Natural := Acquire_Cfg_Slot (My_ID);
                     begin
                        Batch_N := 0;
                        while H /= T and then Batch_N < 128 loop
                           declare
                              Slot : constant Natural :=
                                Natural (H and Queue_Mask);
                              Len  : constant Natural :=
                                Rings (My_ID) (Slot).Pkt_Len;
                           begin
                              if Len >= 10 then
                                 Pkt_Scratch.Length := Len;
                                 Pkt_Scratch.Data (1 .. Len) :=
                                   Rings (My_ID) (Slot).Pkt_Data (1 .. Len);
                                 Handle_Datagram
                                   (Shards (My_ID),
                                    Shard_Conns (My_ID),
                                    Cfg_Slots (Cur_Slot),
                                    To_Endpoint (Rings (My_ID) (Slot).From),
                                    Pkt_Scratch,
                                    Now_Ms,
                                    Rings (My_ID) (Slot).Rx_ECN);
                              end if;
                           end;
                           H := H + 1;
                           Batch_N := Batch_N + 1;
                        end loop;
                        Memory_Fence;
                        Head_Arr (My_ID).Val := Atomic_U32 (H);

                        if Shards (My_ID).Dirty_Count > 0
                          or else Shards (My_ID).Pending_TX > 0
                        then
                           Flush_Dirty (Shards (My_ID), Shard_Conns (My_ID), Now_Ms);
                        end if;
                        if Now_Ms /= Shards (My_ID).Last_Tick_Ms then
                           Tick_Connections
                             (Shards (My_ID),
                              Shard_Conns (My_ID),
                              Now_Ms,
                              Cfg_Slots (Cur_Slot).App_Cfg);
                           Maybe_Reclaim_Shard_Tail (Shards (My_ID), Shard_Conns (My_ID));
                           Sess_Arr (My_ID).Val :=
                             (if Has_Active_Sessions (Shards (My_ID), Shard_Conns (My_ID))
                              then 1 else 0);
                        end if;
                        Release_Cfg_Slot (My_ID);
                     end;
                  else
                     exit when Stop_Arr (My_ID).Val /= 0;
                     if Shards (My_ID).Table.Active_Count > 0
                       and then Spin < 512
                     then
                        Spin := Spin + 1;
                        CPU_Relax;
                     else
                        Spin := 0;
                        Sess_Arr (My_ID).Val :=
                          (if Has_Active_Sessions (Shards (My_ID), Shard_Conns (My_ID))
                           then 1 else 0);
                        Sleep_Arr (My_ID).Val := 1;
                        Memory_Fence;
                        if Unsigned_32 (Tail_Arr (My_ID).Val) = H
                          and then Stop_Arr (My_ID).Val = 0
                          and then (Goaway_Sent or else Drain_Arr (My_ID).Val = 0)
                        then
                           Park_Worker
                             (My_ID,
                              (if Shards (My_ID).Table.Active_Count = 0
                               and then Drain_Arr (My_ID).Val = 0
                               then -1
                               else 10));
                        end if;
                        Sleep_Arr (My_ID).Val := 0;
                        if Shards (My_ID).Table.Active_Count > 0
                          and then Unsigned_32 (Tail_Arr (My_ID).Val) = H
                        then
                           Monotonic_Time_Ms (Now_Ms);
                           declare
                              Tick_Slot : constant Natural := Acquire_Cfg_Slot (My_ID);
                           begin
                              Tick_Connections
                                (Shards (My_ID),
                                 Shard_Conns (My_ID),
                                 Now_Ms,
                                 Cfg_Slots (Tick_Slot).App_Cfg);
                              Release_Cfg_Slot (My_ID);
                           end;
                           Maybe_Reclaim_Shard_Tail (Shards (My_ID), Shard_Conns (My_ID));
                           Sess_Arr (My_ID).Val :=
                             (if Has_Active_Sessions (Shards (My_ID), Shard_Conns (My_ID))
                              then 1 else 0);
                        end if;
                     end if;
                  end if;
               end loop;
            end if;

            Monotonic_Time_Ms (Now_Ms);
            Begin_Graceful_Shutdown
              (Shards (My_ID), Shard_Conns (My_ID), Now_Ms,
               Cfg_Slots (Natural (Unsigned_32 (Active_Cfg) and Cfg_Mask)).App_Cfg.Drain_Period_Ms);
            Close_Shard (Shards (My_ID), Shard_Conns (My_ID));
         end if;
         accept Join;
      end Worker_Task;

      subtype Secondary_Worker_Index is Worker_Index range 2 .. Max_Workers;
      type Secondary_Worker_Array is
        array (Secondary_Worker_Index) of Worker_Task;

      Workers      : Secondary_Worker_Array;
      Has_Event    : Boolean;
      Rx_Batch     : RX_Batch_Array := [others => Empty_RX_Batch_Item];
      Rx_Targets   : array (RX_Batch_Index) of Worker_Index := [others => 1];
      Rx_Count     : RX_Batch_Count;
      St           : Status_Code;
      Now_Ms       : U64;
      Shutdown_Req : Boolean := False;
      Reload_Req   : Boolean := False;
      Touched      : array (Worker_Index) of Boolean;
      Local_Tail   : array (Worker_Index) of Unsigned_32 := [others => 0];
      pragma Unreferenced (Poll_Timeout_Ms);

      procedure Run_Fanout_Step
        (Wait_Ms     : Natural;
         Sock_Closed : out Boolean)
      is
      begin
         Sock_Closed := False;
         Wait_Readable
           (Timeout_Ms => Wait_Ms,
            Readable   => Has_Event,
            Status     => St);
         if St = Closed then
            Sock_Closed := True;
            return;
         end if;
         Monotonic_Time_Ms (Now_Ms);

         if Has_Event then
            declare
               Cur_Slot : constant Natural := Acquire_Cfg_Slot (1);
               Shard1_N : Natural;
            begin
               for Round in 1 .. 8 loop
                  Receive_Batch_ECN (Rx_Batch, Rx_Count, St);
                  exit when St /= Ok or else Rx_Count = 0;

                  Touched := [others => False];
                  Shard1_N := 0;

                  --  Pass 1: Route & publish Shards 2..N FIRST so Workers 2..N run in parallel!
                  for I in 1 .. Rx_Count loop
                     if Rx_Batch (I).Pkt.Length >= 10 then
                        declare
                           Tgt : constant Worker_Index :=
                             Route_Packet_Shard
                               (Rx_Batch (I).From,
                                Rx_Batch (I).Pkt,
                                Num_Workers);
                        begin
                           Rx_Targets (I) := Tgt;
                           if Tgt = 1 then
                              Shard1_N := Shard1_N + 1;
                           else
                              declare
                                 T : constant Unsigned_32 := Local_Tail (Tgt);
                                 H : constant Unsigned_32 :=
                                   Unsigned_32 (Head_Arr (Tgt).Val);
                              begin
                                 if T - H < Queue_Capacity then
                                    declare
                                       Slot : constant Natural :=
                                         Natural (T and Queue_Mask);
                                       Len  : constant Natural :=
                                         Rx_Batch (I).Pkt.Length;
                                    begin
                                       Rings (Tgt) (Slot).From :=
                                         From_Endpoint (Rx_Batch (I).From);
                                       Rings (Tgt) (Slot).Rx_ECN :=
                                         Rx_Batch (I).Rx_ECN;
                                       Rings (Tgt) (Slot).Pkt_Len := Len;
                                       Rings (Tgt) (Slot).Pkt_Data (1 .. Len) :=
                                         Rx_Batch (I).Pkt.Data (1 .. Len);
                                    end;
                                    Local_Tail (Tgt) := T + 1;
                                    Touched (Tgt) := True;
                                 end if;
                              end;
                           end if;
                        end;
                     end if;
                  end loop;

                  Memory_Fence;
                  for W in 2 .. Num_Workers loop
                     if Touched (W) then
                        Tail_Arr (W).Val := Atomic_U32 (Local_Tail (W));
                     end if;
                  end loop;
                  Memory_Fence;
                  for W in 2 .. Num_Workers loop
                     if Touched (W) and then Sleep_Arr (W).Val /= 0 then
                        Unpark_Worker (W);
                     end if;
                  end loop;

                  --  Pass 2: Process Shard 1 zero-copy inline while Workers 2..N run concurrently!
                  if Shard1_N > 0 then
                     for I in 1 .. Rx_Count loop
                        if Rx_Batch (I).Pkt.Length >= 10
                          and then Rx_Targets (I) = 1
                        then
                           Handle_Datagram
                             (Shards (1),
                              Shard_Conns (1),
                              Cfg_Slots (Cur_Slot),
                              Rx_Batch (I).From,
                              Rx_Batch (I).Pkt,
                              Now_Ms,
                              Rx_Batch (I).Rx_ECN);
                        end if;
                     end loop;
                  end if;

                  if Shards (1).Dirty_Count >= 16
                    or else Shards (1).Pending_TX >= 32
                  then
                     Flush_Dirty (Shards (1), Shard_Conns (1), Now_Ms);
                  end if;

                  exit when Rx_Count < Max_RX_Batch;
               end loop;
               if Shards (1).Dirty_Count > 0
                 or else Shards (1).Pending_TX > 0
               then
                  Flush_Dirty (Shards (1), Shard_Conns (1), Now_Ms);
               end if;
               if Now_Ms /= Shards (1).Last_Tick_Ms then
                  Tick_Connections
                    (Shards (1),
                     Shard_Conns (1),
                     Now_Ms,
                     Cfg_Slots (Cur_Slot).App_Cfg);
                  Maybe_Reclaim_Shard_Tail (Shards (1), Shard_Conns (1));
               end if;
               Release_Cfg_Slot (1);
            end;
         else
            declare
               Tick_Slot : constant Natural := Acquire_Cfg_Slot (1);
            begin
               Tick_Connections
                 (Shards (1),
                  Shard_Conns (1),
                  Now_Ms,
                  Cfg_Slots (Tick_Slot).App_Cfg);
               Release_Cfg_Slot (1);
            end;
            Maybe_Reclaim_Shard_Tail (Shards (1), Shard_Conns (1));
         end if;
      end Run_Fanout_Step;
   begin
      Active_Cfg := 0;
      for W in Worker_Index loop
         Head_Arr (W).Val := 0;
         Tail_Arr (W).Val := 0;
         Local_Tail (W) := 0;
         Sleep_Arr (W).Val := 0;
         Drain_Arr (W).Val := 0;
         Drain_Ack_Arr (W).Val := 0;
         Sess_Arr (W).Val := 0;
         Stop_Arr (W).Val := 0;
         Reader_Cfg (W).Val := 0;
         for S in Worker_Index loop
            Head_M (W, S).Val := 0;
            Tail_M (W, S).Val := 0;
         end loop;
         if W <= Num_Workers then
            Init_Shard (Shards (W), W, Num_Workers);
         end if;
      end loop;

      Activate_Worker_Socket (1);

      for W in Secondary_Worker_Index loop
         if W <= Num_Workers then
            Workers (W).Start (W, True);
         else
            Workers (W).Start (W, False);
            Workers (W).Join;
         end if;
      end loop;
      C_Install_Signals (0);

      while not Shutdown_Req loop
         if Kernel_LB then
            Run_Reuseport_Step
              (1,
               Rx_Batch,
               (if Shards (1).Table.Active_Count > 0 then 2 else 250));
         else
            declare
               Closed_Now : Boolean;
            begin
               Run_Fanout_Step
                 ((if Shards (1).Table.Active_Count > 0 then 20 else 250),
                  Closed_Now);
               exit when Closed_Now;
            end;
         end if;

         Check_Reload_Requested (Reload_Req);
         if Reload_Req then
            declare
               Cur_Slot  : constant Natural :=
                 Natural (Unsigned_32 (Active_Cfg) and Cfg_Mask);
               Next_Slot : Natural := Cur_Slot;
               Found_Free : Boolean := False;
               Tmp_Bind  : IP_Address := Loopback_V4_Addr;
               Dummy_B   : Boolean;
               Dummy_P   : Boolean;
               Cfg_Load  : Boolean;
               Cfg_Ok    : Boolean;
               TLS_Ok    : Boolean;
            begin
               --  Wait/select an unused config slot not pinned by any worker reader.
               loop
                  Memory_Fence;
                  for Cand in 0 .. Cfg_Pool_Size - 1 loop
                     if Cand /= Cur_Slot then
                        declare
                           Busy : Boolean := False;
                        begin
                           for W in 1 .. Num_Workers loop
                              if Unsigned_32 (Reader_Cfg (W).Val) = Unsigned_32 (Cand + 1) then
                                 Busy := True;
                                 exit;
                              end if;
                           end loop;
                           if not Busy then
                              Next_Slot  := Cand;
                              Found_Free := True;
                              exit;
                           end if;
                        end;
                     end if;
                  end loop;
                  exit when Found_Free;
                  CPU_Relax;
               end loop;

               Cfg_Slots (Next_Slot) := Cfg_Slots (Cur_Slot);
               Reload_TLS_Certs (Cfg_Slots (Next_Slot).TLS_Cfg, TLS_Ok);
               Load_Server_App_Config
                 (Cfg       => Cfg_Slots (Next_Slot).App_Cfg,
                  Bind_Addr => Tmp_Bind,
                  Has_Bind  => Dummy_B,
                  Has_Port  => Dummy_P,
                  Loaded    => Cfg_Load,
                  Ok        => Cfg_Ok);
               if not TLS_Ok then
                  Ada.Text_IO.Put_Line
                    ("QUIC server: SIGHUP reload FAILED TLS/CA validation; kept previous active policy");
               else
                  Memory_Fence;
                  Active_Cfg := Atomic_U32 (Next_Slot);
                  Memory_Fence;
                  Ada.Text_IO.Put_Line
                    ("QUIC server: SIGHUP atomic TLS certificate & config reload complete"
                     & (if Cfg_Load and then not Cfg_Ok then " (config invalid; kept previous)" else ""));
               end if;
            end;
         end if;

         Check_Shutdown_Requested (Shutdown_Req);
      end loop;

      --  Phase 1: Signal graceful drain (HTTP/3 GOAWAY, stop new Initials) across ALL workers
      --  and keep every worker pumping active transfers for the full configured Drain_Period_Ms!
      Monotonic_Time_Ms (Now_Ms);
      Send_Shutdown_Goaway (Shards (1), Shard_Conns (1), Now_Ms);
      Sess_Arr (1).Val :=
        (if Has_Active_Sessions (Shards (1), Shard_Conns (1)) then 1 else 0);
      Drain_Ack_Arr (1).Val := 1;
      for W in 1 .. Num_Workers loop
         Drain_Arr (W).Val := 1;
      end loop;
      Memory_Fence;
      for W in 2 .. Num_Workers loop
         Unpark_Worker (W);
      end loop;

      declare
         Start_Ms   : constant U64     := Now_Ms;
         Grace_Slot : constant Natural := Acquire_Cfg_Slot (1);
         Grace_Ms   : constant U64     :=
           Cfg_Slots (Grace_Slot).App_Cfg.Drain_Period_Ms;
         Closed_Now : Boolean          := False;
      begin
         Release_Cfg_Slot (1);
         while Grace_Ms > 0 and then not Closed_Now loop
            Monotonic_Time_Ms (Now_Ms);
            Sess_Arr (1).Val :=
              (if Has_Active_Sessions (Shards (1), Shard_Conns (1))
               then 1 else 0);
            Memory_Fence;
            exit when (Now_Ms >= Start_Ms and then Now_Ms - Start_Ms >= Grace_Ms)
              or else
                ((for all W in 1 .. Num_Workers => Drain_Ack_Arr (W).Val /= 0)
                 and then
                 (for all W in 1 .. Num_Workers => Sess_Arr (W).Val = 0));

            if Kernel_LB then
               Run_Reuseport_Step (1, Rx_Batch, 2);
            else
               Run_Fanout_Step (5, Closed_Now);
            end if;
         end loop;
      end;

      --  Phase 2: Drain complete or Drain_Period_Ms elapsed -> stop & close all worker shards
      for W in 2 .. Num_Workers loop
         Stop_Arr (W).Val := 1;
      end loop;
      Memory_Fence;
      for W in 2 .. Num_Workers loop
         Unpark_Worker (W);
      end loop;
      for W in 2 .. Num_Workers loop
         Workers (W).Join;
      end loop;

      Monotonic_Time_Ms (Now_Ms);
      Begin_Graceful_Shutdown
        (Shards (1), Shard_Conns (1), Now_Ms,
         Cfg_Slots (Natural (Unsigned_32 (Active_Cfg) and Cfg_Mask)).App_Cfg.Drain_Period_Ms);
      Close_Shard (Shards (1), Shard_Conns (1));

      Total_Metrics := Zero_Metrics;
      for W in 1 .. Num_Workers loop
         Total_Metrics.Packets_Rx :=
           Saturating_Add
             (Total_Metrics.Packets_Rx, Shards (W).Metrics.Packets_Rx);
         Total_Metrics.Packets_Tx :=
           Saturating_Add
             (Total_Metrics.Packets_Tx, Shards (W).Metrics.Packets_Tx);
         Total_Metrics.Handshakes_Ok :=
           Saturating_Add
             (Total_Metrics.Handshakes_Ok, Shards (W).Metrics.Handshakes_Ok);
         Total_Metrics.Retries_Sent :=
           Saturating_Add
             (Total_Metrics.Retries_Sent, Shards (W).Metrics.Retries_Sent);
         Total_Metrics.Version_Negs :=
           Saturating_Add
             (Total_Metrics.Version_Negs, Shards (W).Metrics.Version_Negs);
         Total_Metrics.Stateless_Resets :=
           Saturating_Add
             (Total_Metrics.Stateless_Resets,
              Shards (W).Metrics.Stateless_Resets);
         Total_Metrics.Replay_Drops :=
           Saturating_Add
             (Total_Metrics.Replay_Drops, Shards (W).Metrics.Replay_Drops);
         Total_Metrics.Key_Updates :=
           Saturating_Add
             (Total_Metrics.Key_Updates, Shards (W).Metrics.Key_Updates);
         Total_Metrics.PTO_Retransmits :=
           Saturating_Add
             (Total_Metrics.PTO_Retransmits,
              Shards (W).Metrics.PTO_Retransmits);
         Total_Metrics.Send_Errors :=
           Saturating_Add
             (Total_Metrics.Send_Errors, Shards (W).Metrics.Send_Errors);
      end loop;
   end Run_Multi_Worker;

end Sparquic.Worker_Pool;
