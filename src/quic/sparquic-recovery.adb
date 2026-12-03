pragma SPARK_Mode (On);

package body Sparquic.Recovery is

   function Icbrt (X : U64) return U64 is
      Lo  : U64 := 0;
      Hi  : U64 := Max_Icbrt_Result;
      Mid : U64;
      Cub : U64;
   begin
      if X = 0 then
         return 0;
      end if;
      while Lo < Hi loop
         pragma Loop_Invariant (Lo <= Hi and then Hi <= Max_Icbrt_Result);
         pragma Loop_Invariant (Lo * Lo * Lo <= X);
         pragma Loop_Invariant
           (Hi = Max_Icbrt_Result or else (Hi + 1) * (Hi + 1) * (Hi + 1) > X);
         pragma Loop_Variant (Decreases => Hi - Lo);
         declare
            Diff : constant U64 := Hi - Lo;
            Step : constant U64 := (Diff + 1) / 2;
         begin
            pragma Assert (Diff >= 1 and then Diff <= Max_Icbrt_Result);
            pragma Assert (Step >= 1 and then Step <= Diff);
            Mid := Lo + Step;
            pragma Assert (Mid > Lo and then Mid <= Hi);
         end;
         Cub := Mid * Mid * Mid;
         if Cub <= X then
            Lo := Mid;
         else
            pragma Assert (Cub > X);
            Hi := Mid - 1;
            pragma Assert (Hi + 1 = Mid);
            pragma Assert ((Hi + 1) * (Hi + 1) * (Hi + 1) = Mid * Mid * Mid);
            pragma Assert ((Hi + 1) * (Hi + 1) * (Hi + 1) > X);
         end if;
      end loop;
      pragma Assert (Lo = Hi);
      pragma Assert
        (Lo = Max_Icbrt_Result or else (Lo + 1) * (Lo + 1) * (Lo + 1) > X);
      return Lo;
   end Icbrt;

   procedure Init
     (Ctx  : out Recovery_Context;
      Algo : CC_Algorithm := CC_NewReno)
   is
   begin
      Ctx      := Initial_Recovery;
      Ctx.Algo := Algo;
   end Init;

   procedure Set_CC_Algorithm
     (Ctx  : in out Recovery_Context;
      Algo : CC_Algorithm)
   is
   begin
      Ctx.Algo := Algo;
   end Set_CC_Algorithm;

   procedure On_CC_Ack_Bytes
     (Ctx           : in out Recovery_Context;
      Acked_Bytes   : U64;
      Largest_Acked : Packet_Number_Value;
      Now_Ms        : U64)
   with
     Post => Ctx.Has_Largest_Acked = Ctx'Old.Has_Largest_Acked
       and then Ctx.Largest_Acked = Ctx'Old.Largest_Acked
       and then Ctx.In_Flight_Count = Ctx'Old.In_Flight_Count
       and then Ctx.Bytes_In_Flight = Ctx'Old.Bytes_In_Flight
   is
   begin
      if Acked_Bytes = 0 then
         return;
      end if;

      case Ctx.Algo is
         when CC_NewReno =>
            if Ctx.Congestion_Window < Ctx.SSThresh then
               Ctx.Congestion_Window :=
                 Saturating_Add (Ctx.Congestion_Window, Acked_Bytes);
            elsif Ctx.Congestion_Window > 0 then
               declare
                  Safe_Ack : constant U64 := U64'Min (Acked_Bytes, 1_000_000);
                  Inc      : constant U64 :=
                    (Max_Datagram_Bytes * Safe_Ack) / Ctx.Congestion_Window;
               begin
                  Ctx.Congestion_Window :=
                    Saturating_Add (Ctx.Congestion_Window, U64'Max (1, Inc));
               end;
            end if;

         when CC_CUBIC =>
            if Ctx.Congestion_Window < Ctx.SSThresh then
               --  RFC 9406 HyStart++: Conservative Slow Start (1/4 growth) or standard Slow Start
               if Ctx.Hystart_In_CSS then
                  Ctx.Congestion_Window :=
                    Saturating_Add (Ctx.Congestion_Window, U64'Max (1, Acked_Bytes / 4));
               else
                  Ctx.Congestion_Window :=
                    Saturating_Add (Ctx.Congestion_Window, Acked_Bytes);
               end if;
            else
               --  RFC 9438 CUBIC congestion avoidance (C = 0.4, beta = 0.7, TCP-friendly W_est)
               if not Ctx.Cubic_Has_Epoch then
                  Ctx.Cubic_Has_Epoch := True;
                  Ctx.Cubic_Epoch_Ms  := Now_Ms;
                  Ctx.Cubic_W_Est     := Ctx.Congestion_Window;
                  if Ctx.Cubic_W_Max <= Ctx.Congestion_Window then
                     Ctx.Cubic_K_Ms         := 0;
                     Ctx.Cubic_Origin_Point := Ctx.Congestion_Window;
                  else
                     declare
                        Diff_Pkts : constant U64 :=
                          U64'Min (1_000_000,
                                   (Ctx.Cubic_W_Max - Ctx.Congestion_Window) / Max_Datagram_Bytes);
                     begin
                        --  K_ms = 1000 * cbrt(Diff_Pkts / 0.4) = cbrt(Diff_Pkts * 2_500_000_000)
                        Ctx.Cubic_K_Ms         := Icbrt (Diff_Pkts * 2_500_000_000);
                        Ctx.Cubic_Origin_Point := Ctx.Cubic_W_Max;
                     end;
                  end if;
               end if;

               declare
                  Elap_Ms  : constant U64 :=
                    (if Now_Ms >= Ctx.Cubic_Epoch_Ms
                     then U64'Min (600_000, Now_Ms - Ctx.Cubic_Epoch_Ms)
                     else 0);
                  RTT_Add  : constant U64 := U64'Min (Max_RTT_Ms, Ctx.RTT.Min_RTT_Ms);
                  T_Ms     : constant U64 := Elap_Ms + RTT_Add;
                  Delta_Ms : constant U64 :=
                    U64'Min (100_000,
                             (if T_Ms >= Ctx.Cubic_K_Ms
                              then T_Ms - Ctx.Cubic_K_Ms
                              else Ctx.Cubic_K_Ms - T_Ms));
                  D10      : constant U64 := Delta_Ms / 10;
                  Off_B    : constant U64 :=
                    (4 * D10 * D10 * D10 * Max_Datagram_Bytes) / 10_000_000;
                  Target   : U64;
                  Safe_Ack  : constant U64 := U64'Min (Acked_Bytes, 1_000_000);
                  Safe_CWND : constant U64 :=
                    U64'Min (100_000_000, U64'Max (1, Ctx.Congestion_Window));
                  Est_Inc   : constant U64 :=
                    (529 * Max_Datagram_Bytes * Safe_Ack) / (1000 * Safe_CWND);
               begin
                  if T_Ms >= Ctx.Cubic_K_Ms then
                     Target := Saturating_Add (Ctx.Cubic_Origin_Point, Off_B);
                  elsif Ctx.Cubic_Origin_Point > Off_B then
                     Target := U64'Max (Min_Window_Bytes, Ctx.Cubic_Origin_Point - Off_B);
                  else
                     Target := Min_Window_Bytes;
                  end if;

                  Ctx.Cubic_W_Est := Saturating_Add (Ctx.Cubic_W_Est, U64'Max (1, Est_Inc));
                  if Ctx.Cubic_W_Est > Target then
                     Target := Ctx.Cubic_W_Est;
                  end if;

                  if Target > Ctx.Congestion_Window then
                     declare
                        Diff_T : constant U64 := U64'Min (100_000_000, Target - Ctx.Congestion_Window);
                        Step_B : constant U64 :=
                          (Diff_T * Max_Datagram_Bytes) / U64'Max (1, Ctx.Congestion_Window);
                     begin
                        Ctx.Congestion_Window :=
                          Saturating_Add (Ctx.Congestion_Window,
                                          U64'Max (1, U64'Min (Safe_Ack, Step_B)));
                     end;
                  end if;
               end;
            end if;

         when CC_BBR =>
            declare
               Safe_Ack   : constant U64 := U64'Min (Acked_Bytes, 1_000_000);
               Min_RTT    : constant U64 := U64'Max (1, U64'Min (Max_RTT_Ms, Ctx.RTT.Min_RTT_Ms));
               Sample_Bps : constant U64 := (Safe_Ack * 1000) / Min_RTT;
               BDP_Bytes  : U64;
               Target_W   : U64;
            begin
               Ctx.BBR_Delivered_Bytes := Saturating_Add (Ctx.BBR_Delivered_Bytes, Safe_Ack);
               if Sample_Bps > Ctx.BBR_BtlBw_Bps then
                  Ctx.BBR_BtlBw_Bps := U64'Min (10_000_000_000, Sample_Bps);
               end if;
               BDP_Bytes := (U64'Min (Ctx.BBR_BtlBw_Bps, 1_000_000_000) * Min_RTT) / 1000;

               if Ctx.BBR_Mode = BBR_Startup then
                  if Largest_Acked > Ctx.Hystart_Round_End_PN then
                     Ctx.Hystart_Round_End_PN := Ctx.Last_Sent_PN;
                     if Ctx.BBR_BtlBw_Bps >= Ctx.BBR_Full_BW + Ctx.BBR_Full_BW / 4 then
                        Ctx.BBR_Full_BW        := Ctx.BBR_BtlBw_Bps;
                        Ctx.BBR_Full_BW_Rounds := 0;
                     elsif Ctx.BBR_Full_BW_Rounds < 10 then
                        Ctx.BBR_Full_BW_Rounds := Ctx.BBR_Full_BW_Rounds + 1;
                     end if;
                     if Ctx.BBR_Full_BW_Rounds >= 3 then
                        Ctx.BBR_Full_BW_Reached := True;
                        Ctx.BBR_Mode            := BBR_Drain;
                     end if;
                  end if;
                  Ctx.Congestion_Window := Saturating_Add (Ctx.Congestion_Window, Safe_Ack);

               elsif Ctx.BBR_Mode = BBR_Drain then
                  if Ctx.Bytes_In_Flight <= U64'Max (Initial_Window_Bytes, BDP_Bytes) then
                     Ctx.BBR_Mode           := BBR_Probe_BW;
                     Ctx.BBR_Cycle_Idx      := 0;
                     Ctx.BBR_Cycle_Start_Ms := Now_Ms;
                  end if;

               elsif Ctx.BBR_Mode = BBR_Probe_BW then
                  if Now_Ms >= Ctx.BBR_Cycle_Start_Ms
                    and then Now_Ms - Ctx.BBR_Cycle_Start_Ms >= Min_RTT
                  then
                     Ctx.BBR_Cycle_Idx      := (Ctx.BBR_Cycle_Idx + 1) mod 8;
                     Ctx.BBR_Cycle_Start_Ms := Now_Ms;
                  end if;
                  Target_W := U64'Max (4 * Max_Datagram_Bytes, 2 * BDP_Bytes);
                  Ctx.Congestion_Window := U64'Max (Min_Window_Bytes, Target_W);
                  if Ctx.BBR_Min_RTT_Stamp > 0
                    and then Now_Ms >= Ctx.BBR_Min_RTT_Stamp
                    and then Now_Ms - Ctx.BBR_Min_RTT_Stamp >= 10_000
                  then
                     Ctx.BBR_Mode          := BBR_Probe_RTT;
                     Ctx.BBR_Probe_RTT_End := Saturating_Add (Now_Ms, 200);
                     Ctx.Congestion_Window := 4 * Max_Datagram_Bytes;
                  end if;

               else --  BBR_Probe_RTT
                  Ctx.Congestion_Window := 4 * Max_Datagram_Bytes;
                  if Now_Ms >= Ctx.BBR_Probe_RTT_End then
                     Ctx.BBR_Min_RTT_Stamp  := Now_Ms;
                     Ctx.BBR_Mode           :=
                       (if Ctx.BBR_Full_BW_Reached then BBR_Probe_BW else BBR_Startup);
                     Ctx.BBR_Cycle_Start_Ms := Now_Ms;
                     Ctx.Congestion_Window  := U64'Max (4 * Max_Datagram_Bytes, 2 * BDP_Bytes);
                  end if;
               end if;
            end;
      end case;
   end On_CC_Ack_Bytes;

   procedure On_CC_RTT_Sample
     (Ctx           : in out Recovery_Context;
      Latest_RTT_Ms : U64;
      Largest_Acked : Packet_Number_Value;
      Now_Ms        : U64)
   with
     Pre  => Latest_RTT_Ms <= Max_RTT_Ms,
     Post => Ctx.Has_Largest_Acked = Ctx'Old.Has_Largest_Acked
       and then Ctx.Largest_Acked = Ctx'Old.Largest_Acked
       and then Ctx.In_Flight_Count = Ctx'Old.In_Flight_Count
       and then Ctx.Bytes_In_Flight = Ctx'Old.Bytes_In_Flight
   is
      Thresh : U64;
   begin
      --  BBR min_rtt expiration stamp refresh
      if Ctx.BBR_Min_RTT_Stamp = 0 or else Latest_RTT_Ms <= Ctx.RTT.Min_RTT_Ms then
         Ctx.BBR_Min_RTT_Stamp := Now_Ms;
      end if;

      --  RFC 9406 HyStart++ slow-start exit detector (active for CUBIC in slow start)
      if Ctx.Algo = CC_CUBIC and then Ctx.Congestion_Window < Ctx.SSThresh then
         if Latest_RTT_Ms < Ctx.Hystart_Cur_Min_RTT then
            Ctx.Hystart_Cur_Min_RTT := Latest_RTT_Ms;
         end if;
         if Ctx.Hystart_RTT_Samples < 1000 then
            Ctx.Hystart_RTT_Samples := Ctx.Hystart_RTT_Samples + 1;
         end if;

         if Largest_Acked > Ctx.Hystart_Round_End_PN then
            if not Ctx.Hystart_In_CSS then
               if Ctx.Hystart_RTT_Samples >= 8
                 and then Ctx.Hystart_Last_Min_RTT < Max_RTT_Ms
                 and then Ctx.Hystart_Cur_Min_RTT < Max_RTT_Ms
               then
                  Thresh := U64'Max (4, U64'Min (16, Ctx.Hystart_Last_Min_RTT / 8));
                  if Ctx.Hystart_Cur_Min_RTT >= Ctx.Hystart_Last_Min_RTT + Thresh then
                     Ctx.Hystart_In_CSS       := True;
                     Ctx.Hystart_CSS_Rounds   := 0;
                     Ctx.Hystart_Baseline_RTT := Ctx.Hystart_Cur_Min_RTT;
                  end if;
               end if;
            else
               if Ctx.Hystart_Cur_Min_RTT < Ctx.Hystart_Baseline_RTT then
                  Ctx.Hystart_In_CSS     := False;
                  Ctx.Hystart_CSS_Rounds := 0;
               else
                  if Ctx.Hystart_CSS_Rounds < 10 then
                     Ctx.Hystart_CSS_Rounds := Ctx.Hystart_CSS_Rounds + 1;
                  end if;
                  if Ctx.Hystart_CSS_Rounds >= 5 then
                     Ctx.SSThresh           := Ctx.Congestion_Window;
                     Ctx.Hystart_In_CSS     := False;
                     Ctx.Hystart_CSS_Rounds := 0;
                  end if;
               end if;
            end if;

            Ctx.Hystart_Last_Min_RTT := Ctx.Hystart_Cur_Min_RTT;
            Ctx.Hystart_Cur_Min_RTT  := Max_RTT_Ms;
            Ctx.Hystart_RTT_Samples  := 0;
            Ctx.Hystart_Round_End_PN := Ctx.Last_Sent_PN;
         end if;
      end if;
   end On_CC_RTT_Sample;

   procedure On_CC_Congestion_Event (Ctx : in out Recovery_Context) with
     Post => Ctx.Has_Largest_Acked = Ctx'Old.Has_Largest_Acked
       and then Ctx.Largest_Acked = Ctx'Old.Largest_Acked
       and then Ctx.In_Flight_Count = Ctx'Old.In_Flight_Count
       and then Ctx.Bytes_In_Flight = Ctx'Old.Bytes_In_Flight
       and then Ctx.Algo = Ctx'Old.Algo
       and then Ctx.Packets = Ctx'Old.Packets
       and then Ctx.Last_Sent_PN = Ctx'Old.Last_Sent_PN
       and then Ctx.Last_Peer_CE_Count = Ctx'Old.Last_Peer_CE_Count
       and then (if Ctx'Old.Algo /= CC_BBR then
                   Ctx.Congestion_Window >= Min_Window_Bytes
                   and then Ctx.Congestion_Window <=
                              U64'Max (Ctx'Old.Congestion_Window, Min_Window_Bytes))
   is
      New_W : U64;
   begin
      case Ctx.Algo is
         when CC_NewReno =>
            Ctx.SSThresh          := U64'Max (Ctx.Congestion_Window / 2, Min_Window_Bytes);
            Ctx.Congestion_Window := Ctx.SSThresh;

         when CC_CUBIC =>
            --  RFC 9438 Section 4.6 & 4.7: fast convergence + beta = 0.7 decrease
            if Ctx.Congestion_Window < Ctx.Cubic_W_Max then
               Ctx.Cubic_W_Max := (U64'Min (Ctx.Congestion_Window, U64'Last / 85) * 85) / 100;
            else
               Ctx.Cubic_W_Max := Ctx.Congestion_Window;
            end if;
            New_W := U64'Max ((U64'Min (Ctx.Congestion_Window, U64'Last / 7) * 7) / 10,
                              Min_Window_Bytes);
            Ctx.SSThresh          := New_W;
            Ctx.Congestion_Window := New_W;
            Ctx.Cubic_Has_Epoch   := False;
            Ctx.Hystart_In_CSS    := False;

         when CC_BBR =>
            --  BBR ignores isolated packet loss for BtlBw, capping extreme overshoot only
            if Ctx.BBR_Mode = BBR_Startup and then Ctx.Congestion_Window > 4 * Initial_Window_Bytes then
               Ctx.Congestion_Window := U64'Max (Min_Window_Bytes, (Ctx.Congestion_Window * 3) / 4);
            end if;
      end case;
   end On_CC_Congestion_Event;

   procedure Update_RTT
     (RTT           : in out RTT_State;
      Latest_RTT_Ms : U64;
      Ack_Delay_Ms  : U64)
   is
      Adj_RTT : U64 := Latest_RTT_Ms;
      Diff    : U64;
   begin
      RTT.Latest_RTT_Ms := Latest_RTT_Ms;

      if not RTT.Has_Sample then
         RTT.Has_Sample      := True;
         RTT.Min_RTT_Ms      := Latest_RTT_Ms;
         RTT.Smoothed_RTT_Ms := Latest_RTT_Ms;
         RTT.RTT_Var_Ms      := Latest_RTT_Ms / 2;
         return;
      end if;

      if Latest_RTT_Ms < RTT.Min_RTT_Ms then
         RTT.Min_RTT_Ms := Latest_RTT_Ms;
      end if;

      if Latest_RTT_Ms >= RTT.Min_RTT_Ms + Ack_Delay_Ms then
         Adj_RTT := Latest_RTT_Ms - Ack_Delay_Ms;
      end if;

      if RTT.Smoothed_RTT_Ms >= Adj_RTT then
         Diff := RTT.Smoothed_RTT_Ms - Adj_RTT;
      else
         Diff := Adj_RTT - RTT.Smoothed_RTT_Ms;
      end if;

      RTT.RTT_Var_Ms      := (3 * RTT.RTT_Var_Ms + Diff) / 4;
      RTT.Smoothed_RTT_Ms := (7 * RTT.Smoothed_RTT_Ms + Adj_RTT) / 8;
   end Update_RTT;

   function Compute_PTO_Ms
     (RTT              : RTT_State;
      Max_Ack_Delay_Ms : U64;
      PTO_Count        : Natural) return U64
   is
      Var_Term : constant U64 :=
        (if 4 * RTT.RTT_Var_Ms > Granularity_Ms then 4 * RTT.RTT_Var_Ms else Granularity_Ms);
      Base_PTO : constant U64 := RTT.Smoothed_RTT_Ms + Var_Term + Max_Ack_Delay_Ms;
      Shift    : constant Natural := Natural'Min (PTO_Count, 10);
   begin
      return Base_PTO * (2**Shift);
   end Compute_PTO_Ms;

   procedure On_Packet_Sent
     (Ctx          : in out Recovery_Context;
      PN           : Packet_Number_Value;
      Sent_Time_Ms : U64;
      Size_Bytes   : Datagram_Length;
      Status       : out Status_Code;
      Is_MTU_Probe : Boolean := False)
   is
      Start_Slot : constant Track_Index :=
        Track_Index (1 + Natural (PN mod U64 (Max_Tracked_Packets)));
      Slot       : Track_Index;
   begin
      if PN > Ctx.Last_Sent_PN then
         Ctx.Last_Sent_PN := PN;
      end if;

      for Step in 0 .. Max_Tracked_Packets - 1 loop
         pragma Loop_Invariant (Ctx = Ctx'Loop_Entry);
         Slot := Track_Index (1 + ((Start_Slot - 1 + Step) mod Max_Tracked_Packets));
         if not Ctx.Packets (Slot).In_Flight then
            Ctx.Packets (Slot) :=
              (In_Flight     => True,
               Acked         => False,
               Lost          => False,
               Is_MTU_Probe  => Is_MTU_Probe,
               PN            => PN,
               Sent_Time_Ms  => Sent_Time_Ms,
               Size_Bytes    => Size_Bytes,
               Has_Stream    => False,
               Stream_ID     => 0,
               Stream_Offset => 0,
               Stream_Len    => 0,
               Stream_Fin    => False);
            Ctx.Bytes_In_Flight := Saturating_Add (Ctx.Bytes_In_Flight, U64 (Size_Bytes));
            if Ctx.In_Flight_Count < Max_Tracked_Packets then
               Ctx.In_Flight_Count := Ctx.In_Flight_Count + 1;
            end if;
            Status              := Ok;
            return;
         end if;
      end loop;

      Status := Table_Full;
   end On_Packet_Sent;

   procedure On_Stream_Packet_Sent
     (Ctx           : in out Recovery_Context;
      PN            : Packet_Number_Value;
      Sent_Time_Ms  : U64;
      Size_Bytes    : Datagram_Length;
      Stream_ID     : VarInt_Value;
      Stream_Offset : VarInt_Value;
      Stream_Len    : Natural;
      Stream_Fin    : Boolean;
      Status        : out Status_Code)
   is
      Start_Slot : constant Track_Index :=
        Track_Index (1 + Natural (PN mod U64 (Max_Tracked_Packets)));
      Slot       : Track_Index;
   begin
      if PN > Ctx.Last_Sent_PN then
         Ctx.Last_Sent_PN := PN;
      end if;

      for Step in 0 .. Max_Tracked_Packets - 1 loop
         pragma Loop_Invariant (Ctx = Ctx'Loop_Entry);
         Slot := Track_Index (1 + ((Start_Slot - 1 + Step) mod Max_Tracked_Packets));
         if not Ctx.Packets (Slot).In_Flight then
            Ctx.Packets (Slot) :=
              (In_Flight     => True,
               Acked         => False,
               Lost          => False,
               Is_MTU_Probe  => False,
               PN            => PN,
               Sent_Time_Ms  => Sent_Time_Ms,
               Size_Bytes    => Size_Bytes,
               Has_Stream    => True,
               Stream_ID     => Stream_ID,
               Stream_Offset => Stream_Offset,
               Stream_Len    => Stream_Len,
               Stream_Fin    => Stream_Fin);
            Ctx.Bytes_In_Flight := Saturating_Add (Ctx.Bytes_In_Flight, U64 (Size_Bytes));
            if Ctx.In_Flight_Count < Max_Tracked_Packets then
               Ctx.In_Flight_Count := Ctx.In_Flight_Count + 1;
            end if;
            Status              := Ok;
            return;
         end if;
      end loop;

      Status := Table_Full;
   end On_Stream_Packet_Sent;

   function PN_In_Ack_Ranges
     (PN              : Packet_Number_Value;
      Largest_Acked   : Packet_Number_Value;
      First_Ack_Range : U64;
      Extra_Ranges    : Ack_Range_List;
      Extra_Count     : Extra_Ack_Count) return Boolean
   is
      First_Min : constant U64 :=
        (if First_Ack_Range <= Largest_Acked then Largest_Acked - First_Ack_Range else 0);
   begin
      if PN >= First_Min and then PN <= Largest_Acked then
         return True;
      end if;
      for R in 1 .. Extra_Count loop
         pragma Loop_Invariant (True);
         if PN >= Extra_Ranges (R).Lo and then PN <= Extra_Ranges (R).Hi then
            return True;
         end if;
      end loop;
      return False;
   end PN_In_Ack_Ranges;

   function Compute_Loss_Delay_Ms (RTT : RTT_State) return U64 is
      Max_RTT : constant U64 :=
        U64'Min (Max_RTT_Ms, U64'Max (RTT.Latest_RTT_Ms, RTT.Smoothed_RTT_Ms));
      Scaled  : constant U64 :=
        (Protocol_Time_Threshold_Num * Max_RTT) / Protocol_Time_Threshold_Den;
   begin
      --  Enforce 10ms floor when using 1ms clock resolution to prevent boundary false-losses
      return U64'Max (U64'Max (Granularity_Ms, 10), Scaled);
   end Compute_Loss_Delay_Ms;

   procedure On_Multi_Ack_Compact_Into
     (Ctx             : in out Recovery_Context;
      Largest_Acked   : Packet_Number_Value;
      First_Ack_Range : U64;
      Extra_Ranges    : Ack_Range_List;
      Extra_Count     : Extra_Ack_Count;
      Ack_Delay_Ms    : U64;
      Now_Ms          : U64;
      Events          : in out Compact_Ack_Array;
      Event_Count     : out Track_Count)
   is
      Acked_Largest_Now : Boolean     := False;
      Largest_Sent_Time : U64         := 0;
      Non_Probe_Lost    : Track_Count := 0;
      Sample_RTT        : U64;
      Loss_Delay_Ms     : U64;
      Prev_Has_Largest  : constant Boolean             := Ctx.Has_Largest_Acked;
      Prev_Largest      : constant Packet_Number_Value := Ctx.Largest_Acked;
      Start_Slot        : constant Track_Index :=
        Track_Index (1 + Natural (Largest_Acked mod U64 (Max_Tracked_Packets)));
      I                 : Track_Index := Start_Slot;
   begin
      Event_Count := 0;

      if Largest_Acked > Ctx.Last_Sent_PN then
         return;
      end if;

      if not Ctx.Has_Largest_Acked or else Largest_Acked > Ctx.Largest_Acked then
         Ctx.Largest_Acked     := Largest_Acked;
         Ctx.Has_Largest_Acked := True;
      end if;

      if Ctx.In_Flight_Count = 0 then
         return;
      end if;

      --  O(1)-per-newly-acked fast path for cumulative in-order ACKs:
      --  When Extra_Count = 0 and all Ctx.In_Flight_Count packets sit contiguously in
      --  (Prev_Largest .. Last_Sent_PN] at their direct PN mod Max_Tracked_Packets slots,
      --  acknowledge only (Prev_Largest .. Largest_Acked] and skip the two 128-slot scans.
      if Extra_Count = 0
        and then Prev_Has_Largest
        and then Largest_Acked > Prev_Largest
        and then Largest_Acked <= Ctx.Last_Sent_PN
        and then Largest_Acked - Prev_Largest - 1 <= First_Ack_Range
        and then Ctx.Last_Sent_PN - Prev_Largest <= U64 (Max_Tracked_Packets)
        and then Ctx.In_Flight_Count = Natural (Ctx.Last_Sent_PN - Prev_Largest)
      then
         declare
            Delta_N  : constant Positive := Positive (Largest_Acked - Prev_Largest);
            Rem_N    : constant Natural  := Natural (Ctx.Last_Sent_PN - Largest_Acked);
            All_Hit  : Boolean           := True;
            Chk_PN   : Packet_Number_Value;
            Chk_Slot : Track_Index;
         begin
            for K in 1 .. Delta_N + Rem_N loop
               pragma Loop_Invariant (Delta_N + Rem_N <= Max_Tracked_Packets);
               Chk_PN   := Prev_Largest + U64 (K);
               Chk_Slot := Track_Index (1 + Natural (Chk_PN mod U64 (Max_Tracked_Packets)));
               if not Ctx.Packets (Chk_Slot).In_Flight
                 or else Ctx.Packets (Chk_Slot).PN /= Chk_PN
               then
                  All_Hit := False;
                  exit;
               end if;
            end loop;

            if All_Hit then
               for K in 1 .. Delta_N loop
                  pragma Loop_Invariant (Ctx.Has_Largest_Acked);
                  pragma Loop_Invariant (Ctx.Largest_Acked >= Largest_Acked);
                  pragma Loop_Invariant (Event_Count <= K - 1 and then Delta_N <= Max_Tracked_Packets);
                  Chk_PN   := Prev_Largest + U64 (K);
                  Chk_Slot := Track_Index (1 + Natural (Chk_PN mod U64 (Max_Tracked_Packets)));
                  if Ctx.Packets (Chk_Slot).In_Flight then
                     Ctx.Packets (Chk_Slot).In_Flight := False;
                     Ctx.Packets (Chk_Slot).Acked     := True;
                     if Ctx.In_Flight_Count > 0 then
                        Ctx.In_Flight_Count := Ctx.In_Flight_Count - 1;
                     end if;
                     if Ctx.Bytes_In_Flight >= U64 (Ctx.Packets (Chk_Slot).Size_Bytes) then
                        Ctx.Bytes_In_Flight :=
                          Ctx.Bytes_In_Flight - U64 (Ctx.Packets (Chk_Slot).Size_Bytes);
                     else
                        Ctx.Bytes_In_Flight := 0;
                     end if;
                     Ctx.Packets_Acked := Saturating_Add (Ctx.Packets_Acked, 1);
                     Event_Count := Event_Count + 1;
                     Events (Event_Count) :=
                       (Is_Lost       => False,
                        Is_MTU_Probe  => Ctx.Packets (Chk_Slot).Is_MTU_Probe,
                        Has_Stream    => Ctx.Packets (Chk_Slot).Has_Stream,
                        Stream_Fin    => Ctx.Packets (Chk_Slot).Stream_Fin,
                        Stream_Len    => Ctx.Packets (Chk_Slot).Stream_Len,
                        Size_Bytes    => Ctx.Packets (Chk_Slot).Size_Bytes,
                        Stream_ID     => Ctx.Packets (Chk_Slot).Stream_ID,
                        Stream_Offset => Ctx.Packets (Chk_Slot).Stream_Offset);
                     if Chk_PN = Largest_Acked then
                        Acked_Largest_Now := True;
                        Largest_Sent_Time := Ctx.Packets (Chk_Slot).Sent_Time_Ms;
                     end if;
                     On_CC_Ack_Bytes
                       (Ctx, U64 (Ctx.Packets (Chk_Slot).Size_Bytes), Largest_Acked, Now_Ms);
                  end if;
               end loop;

               if Acked_Largest_Now and then Now_Ms >= Largest_Sent_Time then
                  Sample_RTT := Now_Ms - Largest_Sent_Time;
                  if Sample_RTT > Max_RTT_Ms then
                     Sample_RTT := Max_RTT_Ms;
                  end if;
                  Update_RTT (Ctx.RTT, Sample_RTT, Ack_Delay_Ms);
                  On_CC_RTT_Sample (Ctx, Sample_RTT, Largest_Acked, Now_Ms);
                  Ctx.PTO_Count := 0;
               end if;
               return;
            end if;
         end;
      end if;

      for Step in 0 .. Max_Tracked_Packets - 1 loop
         pragma Loop_Invariant (Ctx.Has_Largest_Acked);
         pragma Loop_Invariant (Ctx.Largest_Acked >= Largest_Acked);
         pragma Loop_Invariant (Event_Count <= Step);
         exit when Ctx.In_Flight_Count = 0;

         if Ctx.Packets (I).In_Flight
           and then PN_In_Ack_Ranges
                      (Ctx.Packets (I).PN, Largest_Acked, First_Ack_Range,
                       Extra_Ranges, Extra_Count)
         then
            Ctx.Packets (I).In_Flight := False;
            Ctx.Packets (I).Acked     := True;
            if Ctx.In_Flight_Count > 0 then
               Ctx.In_Flight_Count := Ctx.In_Flight_Count - 1;
            end if;
            if Ctx.Bytes_In_Flight >= U64 (Ctx.Packets (I).Size_Bytes) then
               Ctx.Bytes_In_Flight := Ctx.Bytes_In_Flight - U64 (Ctx.Packets (I).Size_Bytes);
            else
               Ctx.Bytes_In_Flight := 0;
            end if;
            Ctx.Packets_Acked := Saturating_Add (Ctx.Packets_Acked, 1);
            if Event_Count < Max_Tracked_Packets then
               Event_Count := Event_Count + 1;
               Events (Event_Count) :=
                 (Is_Lost       => False,
                  Is_MTU_Probe  => Ctx.Packets (I).Is_MTU_Probe,
                  Has_Stream    => Ctx.Packets (I).Has_Stream,
                  Stream_Fin    => Ctx.Packets (I).Stream_Fin,
                  Stream_Len    => Ctx.Packets (I).Stream_Len,
                  Size_Bytes    => Ctx.Packets (I).Size_Bytes,
                  Stream_ID     => Ctx.Packets (I).Stream_ID,
                  Stream_Offset => Ctx.Packets (I).Stream_Offset);
            end if;

            if Ctx.Packets (I).PN = Largest_Acked then
               Acked_Largest_Now := True;
               Largest_Sent_Time := Ctx.Packets (I).Sent_Time_Ms;
            end if;

            On_CC_Ack_Bytes (Ctx, U64 (Ctx.Packets (I).Size_Bytes), Largest_Acked, Now_Ms);
         end if;

         I := (if I = Max_Tracked_Packets then 1 else I + 1);
      end loop;

      if Acked_Largest_Now and then Now_Ms >= Largest_Sent_Time then
         Sample_RTT := Now_Ms - Largest_Sent_Time;
         if Sample_RTT > Max_RTT_Ms then
            Sample_RTT := Max_RTT_Ms;
         end if;
         Update_RTT (Ctx.RTT, Sample_RTT, Ack_Delay_Ms);
         On_CC_RTT_Sample (Ctx, Sample_RTT, Largest_Acked, Now_Ms);
         Ctx.PTO_Count := 0;
      end if;

      if Ctx.In_Flight_Count = 0 then
         return;
      end if;

      Loss_Delay_Ms := Compute_Loss_Delay_Ms (Ctx.RTT);
      for Slot in Track_Index loop
         pragma Loop_Invariant (Ctx.Has_Largest_Acked);
         pragma Loop_Invariant (Ctx.Largest_Acked >= Largest_Acked);
         pragma Loop_Invariant (Event_Count <= Max_Tracked_Packets);
         pragma Loop_Invariant (Non_Probe_Lost <= Max_Tracked_Packets);
         exit when Ctx.In_Flight_Count = 0;

         if Ctx.Packets (Slot).In_Flight
           and then Ctx.Packets (Slot).PN < Ctx.Largest_Acked
           and then ((Ctx.Largest_Acked >= Packet_Threshold
                      and then Ctx.Packets (Slot).PN <= Ctx.Largest_Acked - Packet_Threshold)
                     or else (Now_Ms >= Ctx.Packets (Slot).Sent_Time_Ms
                              and then Now_Ms - Ctx.Packets (Slot).Sent_Time_Ms >= Loss_Delay_Ms))
         then
            Ctx.Packets (Slot).In_Flight := False;
            Ctx.Packets (Slot).Lost      := True;
            if Ctx.In_Flight_Count > 0 then
               Ctx.In_Flight_Count := Ctx.In_Flight_Count - 1;
            end if;
            if Ctx.Bytes_In_Flight >= U64 (Ctx.Packets (Slot).Size_Bytes) then
               Ctx.Bytes_In_Flight := Ctx.Bytes_In_Flight - U64 (Ctx.Packets (Slot).Size_Bytes);
            else
               Ctx.Bytes_In_Flight := 0;
            end if;
            Ctx.Packets_Lost := Saturating_Add (Ctx.Packets_Lost, 1);
            if Event_Count < Max_Tracked_Packets then
               Event_Count := Event_Count + 1;
               Events (Event_Count) :=
                 (Is_Lost       => True,
                  Is_MTU_Probe  => Ctx.Packets (Slot).Is_MTU_Probe,
                  Has_Stream    => Ctx.Packets (Slot).Has_Stream,
                  Stream_Fin    => Ctx.Packets (Slot).Stream_Fin,
                  Stream_Len    => Ctx.Packets (Slot).Stream_Len,
                  Size_Bytes    => Ctx.Packets (Slot).Size_Bytes,
                  Stream_ID     => Ctx.Packets (Slot).Stream_ID,
                  Stream_Offset => Ctx.Packets (Slot).Stream_Offset);
            end if;
            if not Ctx.Packets (Slot).Is_MTU_Probe and then Non_Probe_Lost < Max_Tracked_Packets then
               Non_Probe_Lost := Non_Probe_Lost + 1;
            end if;
         end if;
      end loop;

      if Non_Probe_Lost > 0 then
         On_CC_Congestion_Event (Ctx);
      end if;
   end On_Multi_Ack_Compact_Into;

   procedure On_Multi_Ack_Compact
     (Ctx             : in out Recovery_Context;
      Largest_Acked   : Packet_Number_Value;
      First_Ack_Range : U64;
      Extra_Ranges    : Ack_Range_List;
      Extra_Count     : Extra_Ack_Count;
      Ack_Delay_Ms    : U64;
      Now_Ms          : U64;
      Events          : out Compact_Ack_Array;
      Event_Count     : out Track_Count)
   is
   begin
      Events := [others => Empty_Compact_Ack];
      On_Multi_Ack_Compact_Into
        (Ctx, Largest_Acked, First_Ack_Range, Extra_Ranges, Extra_Count,
         Ack_Delay_Ms, Now_Ms, Events, Event_Count);
   end On_Multi_Ack_Compact;

   procedure On_Multi_Ack_Received
     (Ctx             : in out Recovery_Context;
      Largest_Acked   : Packet_Number_Value;
      First_Ack_Range : U64;
      Extra_Ranges    : Ack_Range_List;
      Extra_Count     : Extra_Ack_Count;
      Ack_Delay_Ms    : U64;
      Now_Ms          : U64;
      Acked_Packets   : out Sent_Packet_Array;
      Newly_Acked     : out Track_Count;
      Lost_Packets    : out Sent_Packet_Array;
      Newly_Lost      : out Track_Count)
   is
      Acked_Largest_Now : Boolean     := False;
      Largest_Sent_Time : U64         := 0;
      Non_Probe_Lost    : Track_Count := 0;
      Sample_RTT        : U64;
      Loss_Delay_Ms     : U64;
   begin
      Acked_Packets := [others => Empty_Sent_Packet];
      Lost_Packets  := [others => Empty_Sent_Packet];
      Newly_Acked   := 0;
      Newly_Lost    := 0;

      if Largest_Acked > Ctx.Last_Sent_PN then
         return;
      end if;

      if not Ctx.Has_Largest_Acked or else Largest_Acked > Ctx.Largest_Acked then
         Ctx.Largest_Acked     := Largest_Acked;
         Ctx.Has_Largest_Acked := True;
      end if;

      if Ctx.In_Flight_Count = 0 then
         return;
      end if;

      --  1. Mark newly acknowledged packets across First_Ack_Range and all Extra_Ranges
      for I in Track_Index loop
         pragma Loop_Invariant (Ctx.Has_Largest_Acked);
         pragma Loop_Invariant (Ctx.Largest_Acked >= Largest_Acked);
         pragma Loop_Invariant (Newly_Acked <= I - 1);

         if Ctx.Packets (I).In_Flight
           and then PN_In_Ack_Ranges
                      (Ctx.Packets (I).PN, Largest_Acked, First_Ack_Range,
                       Extra_Ranges, Extra_Count)
         then
            Ctx.Packets (I).In_Flight := False;
            Ctx.Packets (I).Acked     := True;
            if Ctx.In_Flight_Count > 0 then
               Ctx.In_Flight_Count := Ctx.In_Flight_Count - 1;
            end if;
            if Ctx.Bytes_In_Flight >= U64 (Ctx.Packets (I).Size_Bytes) then
               Ctx.Bytes_In_Flight := Ctx.Bytes_In_Flight - U64 (Ctx.Packets (I).Size_Bytes);
            else
               Ctx.Bytes_In_Flight := 0;
            end if;
            Ctx.Packets_Acked         := Saturating_Add (Ctx.Packets_Acked, 1);
            Newly_Acked               := Newly_Acked + 1;
            Acked_Packets (Newly_Acked) := Ctx.Packets (I);

            if Ctx.Packets (I).PN = Largest_Acked then
               Acked_Largest_Now := True;
               Largest_Sent_Time := Ctx.Packets (I).Sent_Time_Ms;
            end if;

            On_CC_Ack_Bytes (Ctx, U64 (Ctx.Packets (I).Size_Bytes), Largest_Acked, Now_Ms);
         end if;
      end loop;

      --  2. Update RTT if Largest_Acked was newly acknowledged
      if Acked_Largest_Now and then Now_Ms >= Largest_Sent_Time then
         Sample_RTT := Now_Ms - Largest_Sent_Time;
         if Sample_RTT > Max_RTT_Ms then
            Sample_RTT := Max_RTT_Ms;
         end if;
         Update_RTT (Ctx.RTT, Sample_RTT, Ack_Delay_Ms);
         On_CC_RTT_Sample (Ctx, Sample_RTT, Largest_Acked, Now_Ms);
         Ctx.PTO_Count := 0;
      end if;

      if Ctx.In_Flight_Count = 0 then
         return;
      end if;

      --  3. RFC 9002 Section 6.1.1 & 6.1.2: packet-threshold (>= 3) or time-threshold (9/8*max_rtt)
      Loss_Delay_Ms := Compute_Loss_Delay_Ms (Ctx.RTT);
      for I in Track_Index loop
         pragma Loop_Invariant (Ctx.Has_Largest_Acked);
         pragma Loop_Invariant (Ctx.Largest_Acked >= Largest_Acked);
         pragma Loop_Invariant (Newly_Lost <= I - 1);
         pragma Loop_Invariant (Non_Probe_Lost <= Newly_Lost);

         if Ctx.Packets (I).In_Flight
           and then Ctx.Packets (I).PN < Ctx.Largest_Acked
           and then ((Ctx.Largest_Acked >= Packet_Threshold
                      and then Ctx.Packets (I).PN <= Ctx.Largest_Acked - Packet_Threshold)
                     or else (Now_Ms >= Ctx.Packets (I).Sent_Time_Ms
                              and then Now_Ms - Ctx.Packets (I).Sent_Time_Ms >= Loss_Delay_Ms))
         then
            Ctx.Packets (I).In_Flight := False;
            Ctx.Packets (I).Lost      := True;
            if Ctx.In_Flight_Count > 0 then
               Ctx.In_Flight_Count := Ctx.In_Flight_Count - 1;
            end if;
            if Ctx.Bytes_In_Flight >= U64 (Ctx.Packets (I).Size_Bytes) then
               Ctx.Bytes_In_Flight := Ctx.Bytes_In_Flight - U64 (Ctx.Packets (I).Size_Bytes);
            else
               Ctx.Bytes_In_Flight := 0;
            end if;
            Ctx.Packets_Lost         := Saturating_Add (Ctx.Packets_Lost, 1);
            Newly_Lost               := Newly_Lost + 1;
            Lost_Packets (Newly_Lost) := Ctx.Packets (I);
            if not Ctx.Packets (I).Is_MTU_Probe then
               Non_Probe_Lost := Non_Probe_Lost + 1;
            end if;
         end if;
      end loop;

      --  4. RFC 9002 Section 7.3.2 & RFC 8899: ignore DPLPMTUD MTU probe loss for CWND
      if Non_Probe_Lost > 0 then
         On_CC_Congestion_Event (Ctx);
      end if;
   end On_Multi_Ack_Received;

   procedure On_Ack_Received
     (Ctx             : in out Recovery_Context;
      Largest_Acked   : Packet_Number_Value;
      First_Ack_Range : U64;
      Ack_Delay_Ms    : U64;
      Now_Ms          : U64;
      Newly_Acked     : out Natural;
      Newly_Lost      : out Natural)
   is
      Dummy_Ranges : constant Ack_Range_List := [others => Empty_Ack_Range];
      Acked_Arr    : Sent_Packet_Array;
      Lost_Arr     : Sent_Packet_Array;
      N_Ack        : Track_Count;
      N_Lost       : Track_Count;
   begin
      On_Multi_Ack_Received
        (Ctx             => Ctx,
         Largest_Acked   => Largest_Acked,
         First_Ack_Range => First_Ack_Range,
         Extra_Ranges    => Dummy_Ranges,
         Extra_Count     => 0,
         Ack_Delay_Ms    => Ack_Delay_Ms,
         Now_Ms          => Now_Ms,
         Acked_Packets   => Acked_Arr,
         Newly_Acked     => N_Ack,
         Lost_Packets    => Lost_Arr,
         Newly_Lost      => N_Lost);
      Newly_Acked := (if N_Ack > 0 and then Acked_Arr (1).In_Flight then 0 else N_Ack);
      Newly_Lost  := (if N_Lost > 0 and then Lost_Arr (1).In_Flight then 0 else N_Lost);
   end On_Ack_Received;

   procedure Check_PTO_Expired
     (Ctx              : in out Recovery_Context;
      Max_Ack_Delay_Ms : U64;
      Now_Ms           : U64;
      Expired_Packets  : out Sent_Packet_Array;
      Expired_Count    : out Track_Count)
   is
      PTO_Ms  : U64;
      Safe_AD : constant U64 := U64'Min (Max_Ack_Delay_Ms, Max_RTT_Ms);
   begin
      Expired_Packets := [others => Empty_Sent_Packet];
      Expired_Count   := 0;

      if Ctx.Bytes_In_Flight = 0 or else Ctx.In_Flight_Count = 0 then
         return;
      end if;

      if Ctx.RTT.Smoothed_RTT_Ms <= Max_RTT_Ms and then Ctx.RTT.RTT_Var_Ms <= Max_RTT_Ms then
         PTO_Ms := Compute_PTO_Ms (Ctx.RTT, Safe_AD, Ctx.PTO_Count);
      else
         PTO_Ms := Initial_RTT_Ms;
      end if;

      --  Reclaim up to 2 oldest PTO-expired in-flight packets for fresh-PN retransmission
      for I in Track_Index loop
         pragma Loop_Invariant (Expired_Count <= 2 and then Expired_Count <= I - 1);
         if Expired_Count < 2
           and then Ctx.Packets (I).In_Flight
           and then Now_Ms >= Ctx.Packets (I).Sent_Time_Ms
           and then Now_Ms - Ctx.Packets (I).Sent_Time_Ms >= PTO_Ms
         then
            Ctx.Packets (I).In_Flight := False;
            Ctx.Packets (I).Lost      := True;
            if Ctx.In_Flight_Count > 0 then
               Ctx.In_Flight_Count := Ctx.In_Flight_Count - 1;
            end if;
            if Ctx.Bytes_In_Flight >= U64 (Ctx.Packets (I).Size_Bytes) then
               Ctx.Bytes_In_Flight := Ctx.Bytes_In_Flight - U64 (Ctx.Packets (I).Size_Bytes);
            else
               Ctx.Bytes_In_Flight := 0;
            end if;
            Expired_Count                   := Expired_Count + 1;
            Expired_Packets (Expired_Count) := Ctx.Packets (I);
         end if;
      end loop;

      if Expired_Count > 0 and then Ctx.PTO_Count < 10 then
         Ctx.PTO_Count := Ctx.PTO_Count + 1;
      end if;
   end Check_PTO_Expired;

   procedure Check_Loss_Timer
     (Ctx          : in out Recovery_Context;
      Now_Ms       : U64;
      Lost_Packets : out Sent_Packet_Array;
      Newly_Lost   : out Track_Count)
   is
      Loss_Delay_Ms  : U64;
      Non_Probe_Lost : Track_Count := 0;
   begin
      Lost_Packets := [others => Empty_Sent_Packet];
      Newly_Lost   := 0;

      if not Ctx.Has_Largest_Acked
        or else Ctx.Bytes_In_Flight = 0
        or else Ctx.In_Flight_Count = 0
      then
         return;
      end if;

      Loss_Delay_Ms := Compute_Loss_Delay_Ms (Ctx.RTT);
      for I in Track_Index loop
         pragma Loop_Invariant (Newly_Lost <= I - 1);
         pragma Loop_Invariant (Non_Probe_Lost <= Newly_Lost);
         if Ctx.Packets (I).In_Flight
           and then Ctx.Packets (I).PN < Ctx.Largest_Acked
           and then Now_Ms >= Ctx.Packets (I).Sent_Time_Ms
           and then Now_Ms - Ctx.Packets (I).Sent_Time_Ms >= Loss_Delay_Ms
         then
            Ctx.Packets (I).In_Flight := False;
            Ctx.Packets (I).Lost      := True;
            if Ctx.In_Flight_Count > 0 then
               Ctx.In_Flight_Count := Ctx.In_Flight_Count - 1;
            end if;
            if Ctx.Bytes_In_Flight >= U64 (Ctx.Packets (I).Size_Bytes) then
               Ctx.Bytes_In_Flight := Ctx.Bytes_In_Flight - U64 (Ctx.Packets (I).Size_Bytes);
            else
               Ctx.Bytes_In_Flight := 0;
            end if;
            Ctx.Packets_Lost         := Saturating_Add (Ctx.Packets_Lost, 1);
            Newly_Lost               := Newly_Lost + 1;
            Lost_Packets (Newly_Lost) := Ctx.Packets (I);
            if not Ctx.Packets (I).Is_MTU_Probe then
               Non_Probe_Lost := Non_Probe_Lost + 1;
            end if;
         end if;
      end loop;

      if Non_Probe_Lost > 0 then
         On_CC_Congestion_Event (Ctx);
      end if;
   end Check_Loss_Timer;

   procedure On_ECN_CE_Event
     (Ctx           : in out Recovery_Context;
      CE_Count      : U64;
      Largest_Acked : Packet_Number_Value)
   is
   begin
      if CE_Count <= Ctx.Last_Peer_CE_Count then
         return;
      end if;
      Ctx.Last_Peer_CE_Count := CE_Count;

      if not Ctx.In_ECN_Recovery or else Largest_Acked > Ctx.ECN_Recovery_End_PN then
         On_CC_Congestion_Event (Ctx);
         Ctx.In_ECN_Recovery     := True;
         Ctx.ECN_Recovery_End_PN := Ctx.Last_Sent_PN;
      end if;
   end On_ECN_CE_Event;

   procedure Consume_Pacing
     (Ctx     : in out Recovery_Context;
      Bytes   : U64;
      Now_Ms  : U64;
      Allowed : out Boolean)
   is
      SRTT_Ms   : U64;
      Elapsed   : U64;
      Rate_B_Ms : U64;
      Burst_Cap : U64;
      Refill    : U64;
      BBR_Gain  : U64;
   begin
      if not Ctx.RTT.Has_Sample
        or else Ctx.RTT.Smoothed_RTT_Ms <= 10
        or else Ctx.RTT.Min_RTT_Ms <= 4
      then
         Ctx.Last_Pacing_Ms := Now_Ms;
         Allowed            := True;
         return;
      end if;

      SRTT_Ms := Ctx.RTT.Smoothed_RTT_Ms;
      if Now_Ms > Ctx.Last_Pacing_Ms then
         Elapsed := U64'Min (1000, Now_Ms - Ctx.Last_Pacing_Ms);
         Ctx.Last_Pacing_Ms := Now_Ms;
         if Ctx.Algo = CC_BBR and then Ctx.BBR_BtlBw_Bps > 0 then
            case Ctx.BBR_Mode is
               when BBR_Startup   => BBR_Gain := 289;
               when BBR_Drain     => BBR_Gain := 35;
               when BBR_Probe_BW  =>
                  BBR_Gain := (if Ctx.BBR_Cycle_Idx = 0 then 125
                               elsif Ctx.BBR_Cycle_Idx = 1 then 75
                               else 100);
               when BBR_Probe_RTT => BBR_Gain := 100;
            end case;
            Rate_B_Ms :=
              U64'Max (1, (U64'Min (Ctx.BBR_BtlBw_Bps, 1_000_000_000) * BBR_Gain) / 100_000);
         else
            Rate_B_Ms := U64'Max (1, ((U64'Min (Ctx.Congestion_Window, 64 * 1024 * 1024) * 5) / 4) / SRTT_Ms);
         end if;
         Refill    := Elapsed * Rate_B_Ms;
         Burst_Cap := U64'Max (Initial_Window_Bytes, Ctx.Congestion_Window / 4);
         Ctx.Pacing_Tokens := U64'Min (Burst_Cap, Saturating_Add (Ctx.Pacing_Tokens, Refill));
      elsif Ctx.Last_Pacing_Ms = 0 then
         Ctx.Last_Pacing_Ms := Now_Ms;
      end if;

      if Ctx.Pacing_Tokens >= Bytes or else Ctx.Bytes_In_Flight < Initial_Window_Bytes then
         if Ctx.Pacing_Tokens >= Bytes then
            Ctx.Pacing_Tokens := Ctx.Pacing_Tokens - Bytes;
         else
            Ctx.Pacing_Tokens := 0;
         end if;
         Allowed := True;
      else
         Allowed := False;
      end if;
   end Consume_Pacing;

end Sparquic.Recovery;
