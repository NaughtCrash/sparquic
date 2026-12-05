pragma SPARK_Mode (On);

package body Sparquic.HS_Pool with
  SPARK_Mode => On
is

   function Is_Valid_HS_Pool (P : HS_Pool_State) return Boolean is
     ((for all H in 1 .. P.High_Water => P.Slots (H)'Initialized)
      and then (for all I in Conn_Index => P.Slot_Map (I) <= P.High_Water));

   function Has_Saved_Init_Flight
     (P   : HS_Pool_State;
      Idx : Conn_Index) return Boolean
   is
      S : constant HS_Pool_Slot := P.Slot_Map (Idx);
   begin
      return S > 0 and then P.Slots (S).Flight.Init.Length > 0;
   end Has_Saved_Init_Flight;

   function Saved_Init_Slot_Flags
     (P : HS_Pool_State) return HS_Slot_Bool_Array
   is
     ([for K in HS_Pool_Idx =>
         (if K <= P.High_Water then P.Slots (K).Flight.Init.Length > 0
          else False)]);

   function Get_Initial_Continuation
     (P : HS_Pool_State; Idx : Conn_Index) return Raw_Datagram
   is
     (if P.Slot_Map (Idx) = 0 then Empty_Raw_Datagram
      else From_Datagram (P.Slots (P.Slot_Map (Idx)).HS.Server_Initial_Continuation));

   function Get_Flight
     (P   : HS_Pool_State;
      Idx : Conn_Index) return Saved_HS_Flight
   is
     (if P.Slot_Map (Idx) = 0 then Empty_HS_Flight
      else P.Slots (P.Slot_Map (Idx)).Flight);

   procedure Init_HS_Pool (P : out HS_Pool_State) is
   begin
      P.Slot_Map     := [others => 0];
      P.High_Water   := 0;
      P.Active_Count := 0;
   end Init_HS_Pool;

   procedure Release_Slot_For_Conn
     (P   : in out HS_Pool_State;
      Idx : Conn_Index)
   is
      Slot : constant HS_Pool_Slot := P.Slot_Map (Idx);
   begin
      if Slot > 0 then
         Zeroize_Handshake_Buffer (P.Slots (Slot).HS);
         P.Slots (Slot).Flight.Init.Length := 0;
         P.Slots (Slot).Flight.HS_1.Length := 0;
         P.Slots (Slot).Flight.HS_2.Length := 0;
         P.Slots (Slot).Flight.HS_3.Length := 0;
         P.Slots (Slot).Flight.HS_4.Length := 0;
         if P.Slots (Slot).Used and then P.Active_Count > 0 then
            P.Active_Count := P.Active_Count - 1;
         end if;
         P.Slots (Slot).Used := False;
         P.Slot_Map (Idx)    := 0;
      end if;
   end Release_Slot_For_Conn;

   procedure Alloc_Slot_For_Conn
     (P     : in out HS_Pool_State;
      Idx   : Conn_Index;
      Found : out Boolean)
   is
   begin
      Release_Slot_For_Conn (P, Idx);
      Found := False;
      for K in 1 .. P.High_Water loop
         pragma Loop_Invariant
           (not Found
            and then P.Slot_Map (Idx) = 0
            and then Is_Valid_HS_Pool (P));
         pragma Loop_Invariant
           (P.High_Water = P.High_Water'Loop_Entry
            and then (for all J in Conn_Index =>
                        P.Slot_Map (J) = P.Slot_Map'Loop_Entry (J)));
         if not P.Slots (K).Used then
            P.Slots (K).Used := True;
            if P.Active_Count < Max_HS_Pool_Slots then
               P.Active_Count := P.Active_Count + 1;
            end if;
            Zeroize_Handshake_Buffer (P.Slots (K).HS);
            P.Slots (K).Flight.Init.Length := 0;
            P.Slots (K).Flight.HS_1.Length := 0;
            P.Slots (K).Flight.HS_2.Length := 0;
            P.Slots (K).Flight.HS_3.Length := 0;
            P.Slots (K).Flight.HS_4.Length := 0;
            P.Slot_Map (Idx) := K;
            Found := True;
            return;
         end if;
      end loop;

      if P.High_Water < Max_HS_Pool_Slots then
         P.High_Water := P.High_Water + 1;
         declare
            K : constant HS_Pool_Idx := P.High_Water;
         begin
            P.Slots (K)      := Empty_HS_Slot;
            P.Slots (K).Used := True;
            if P.Active_Count < Max_HS_Pool_Slots then
               P.Active_Count := P.Active_Count + 1;
            end if;
            P.Slot_Map (Idx) := K;
            Found := True;
         end;
      end if;
   end Alloc_Slot_For_Conn;

   procedure Set_Flight_Init
     (P   : in out HS_Pool_State;
      Idx : Conn_Index;
      Pkt : Datagram)
   is
      S : constant HS_Pool_Idx := P.Slot_Map (Idx);
   begin
      P.Slots (S).Flight.Init := From_Datagram (Pkt);
   end Set_Flight_Init;

   procedure Set_Flight_All
     (P        : in out HS_Pool_State;
      Idx      : Conn_Index;
      Out_Init : Datagram;
      Out_HS_1 : Datagram;
      Out_HS_2 : Datagram;
      Out_HS_3 : Datagram;
      Out_HS_4 : Datagram)
   is
      S : constant HS_Pool_Idx := P.Slot_Map (Idx);
   begin
      P.Slots (S).Flight.Init := From_Datagram (Out_Init);
      P.Slots (S).Flight.HS_1 := From_Datagram (Out_HS_1);
      P.Slots (S).Flight.HS_2 := From_Datagram (Out_HS_2);
      P.Slots (S).Flight.HS_3 := From_Datagram (Out_HS_3);
      P.Slots (S).Flight.HS_4 := From_Datagram (Out_HS_4);
   end Set_Flight_All;

   procedure Run_Accept_Initial_0RTT
     (P                  : in out HS_Pool_State;
      Idx                : Conn_Index;
      Conn               : in out QUIC_Connection;
      Client_Peer        : Endpoint;
      Server_CID         : Connection_ID;
      Server_Secret      : X25519_Key;
      Server_Random      : Random_Bytes;
      TLS_Cfg            : Server_TLS_Config;
      Ticket_Key         : Sparquic.AES_GCM.AES128_Key;
      Replay             : in out Early_Data_Replay_Filter;
      In_Initial         : Datagram;
      Out_Initial        : out Datagram;
      Out_Handshake      : out Datagram;
      Out_Handshake_2    : out Datagram;
      Out_Handshake_3    : out Datagram;
      Out_Handshake_4    : out Datagram;
      Status             : out Status_Code;
      Used_Retry         : Boolean := False;
      Orig_DCID_Override : Connection_ID := Empty_CID;
      App_Cfg            : Server_App_Config := Default_Server_App_Config;
      Cur_Ms             : U64 := 0)
   is
      S : constant HS_Pool_Idx := P.Slot_Map (Idx);
   begin
      Server_Accept_Initial_TLS13_0RTT_In_Slot
        (Conn               => Conn,
         HS                 => P.Slots (S).HS,
         Client_Peer        => Client_Peer,
         Server_CID         => Server_CID,
         Server_Secret      => Server_Secret,
         Server_Random      => Server_Random,
         TLS_Cfg            => TLS_Cfg,
         Ticket_Key         => Ticket_Key,
         Replay             => Replay,
         In_Initial         => In_Initial,
         Out_Initial        => Out_Initial,
         Out_Handshake      => Out_Handshake,
         Out_Handshake_2    => Out_Handshake_2,
         Out_Handshake_3    => Out_Handshake_3,
         Out_Handshake_4    => Out_Handshake_4,
         Status             => Status,
         Used_Retry         => Used_Retry,
         Orig_DCID_Override => Orig_DCID_Override,
         App_Cfg            => App_Cfg,
         Cur_Ms             => Cur_Ms);
   end Run_Accept_Initial_0RTT;

   procedure Run_Continue_Initial
     (P               : in out HS_Pool_State;
      Idx             : Conn_Index;
      Conn            : in out QUIC_Connection;
      TLS_Cfg         : Server_TLS_Config;
      In_Initial      : Datagram;
      Out_Initial     : out Datagram;
      Out_Handshake   : out Datagram;
      Out_Handshake_2 : out Datagram;
      Out_Handshake_3 : out Datagram;
      Out_Handshake_4 : out Datagram;
      Status          : out Status_Code;
      App_Cfg         : Server_App_Config := Default_Server_App_Config)
   is
      S : constant HS_Pool_Idx := P.Slot_Map (Idx);
   begin
      Server_Continue_Initial_TLS13
        (Conn            => Conn,
         HS              => P.Slots (S).HS,
         TLS_Cfg         => TLS_Cfg,
         In_Initial      => In_Initial,
         Out_Initial     => Out_Initial,
         Out_Handshake   => Out_Handshake,
         Out_Handshake_2 => Out_Handshake_2,
         Out_Handshake_3 => Out_Handshake_3,
         Out_Handshake_4 => Out_Handshake_4,
         Status          => Status,
         App_Cfg         => App_Cfg);
   end Run_Continue_Initial;

   procedure Run_Process_Client_Handshake
     (P             : in out HS_Pool_State;
      Idx           : Conn_Index;
      Conn          : in out QUIC_Connection;
      Peer          : Endpoint;
      In_Handshake  : Datagram;
      Out_HS_Ack    : out Datagram;
      Out_Done      : out Datagram;
      Packet_Bytes  : out Natural;
      Status        : out Status_Code;
      Emit_Done_Pkt : Boolean    := True;
      Client_CA_DER : Byte_Array := Zero_CA_Bytes)
   is
      S : constant HS_Pool_Idx := P.Slot_Map (Idx);
   begin
      Server_Process_Client_Handshake_Ex
        (Conn          => Conn,
         HS            => P.Slots (S).HS,
         Peer          => Peer,
         In_Handshake  => In_Handshake,
         Out_HS_Ack    => Out_HS_Ack,
         Out_Done      => Out_Done,
         Packet_Bytes  => Packet_Bytes,
         Status        => Status,
         Emit_Done_Pkt => Emit_Done_Pkt,
         Client_CA_DER => Client_CA_DER);
   end Run_Process_Client_Handshake;

end Sparquic.HS_Pool;
