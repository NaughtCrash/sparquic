pragma SPARK_Mode (On);
pragma Unevaluated_Use_Of_Old (Allow);

with Sparquic.Types;      use Sparquic.Types;
with Sparquic.App_Config; use Sparquic.App_Config;
with Sparquic.Header;     use Sparquic.Header;
with Sparquic.X25519;     use Sparquic.X25519;
with Sparquic.AES_GCM;
with Sparquic.TLS13;      use Sparquic.TLS13;
with Sparquic.Connection; use Sparquic.Connection;

--  Encapsulated per-shard Handshake buffer & retransmit flight pool.
--  Keeps Relaxed_Initialization quantifiers strictly private so higher-level
--  Server_Engine SPARK proofs remain fast and modular.
package Sparquic.HS_Pool with
  SPARK_Mode => On
is
   Max_HS_Pool_Slots : constant := 1024;
   subtype HS_Pool_Slot is Natural  range 0 .. Max_HS_Pool_Slots;
   subtype HS_Pool_Idx  is Positive range 1 .. Max_HS_Pool_Slots;

   type Raw_Datagram is record
      Length : Datagram_Length;
      Data   : Datagram_Buffer;
   end record;

   Empty_Raw_Datagram : constant Raw_Datagram :=
     (Length => 0, Data => [others => 0]);

   function To_Datagram (R : Raw_Datagram) return Datagram is
     ((Length => R.Length, Data => R.Data))
   with Inline;

   function From_Datagram (D : Datagram) return Raw_Datagram is
     ((Length => D.Length, Data => D.Data))
   with Inline;

   type Saved_HS_Flight is record
      Init : Raw_Datagram;
      HS_1 : Raw_Datagram;
      HS_2 : Raw_Datagram;
      HS_3 : Raw_Datagram;
      HS_4 : Raw_Datagram;
   end record;

   Empty_HS_Flight : constant Saved_HS_Flight :=
     (Init => Empty_Raw_Datagram,
      HS_1 => Empty_Raw_Datagram,
      HS_2 => Empty_Raw_Datagram,
      HS_3 => Empty_Raw_Datagram,
      HS_4 => Empty_Raw_Datagram);

   type HS_Slot_Entry is record
      Used   : Boolean;
      HS     : Handshake_Buffer;
      Flight : Saved_HS_Flight;
   end record;

   Empty_HS_Slot : constant HS_Slot_Entry :=
     (Used   => False,
      HS     => Empty_Handshake_Buffer,
      Flight => Empty_HS_Flight);

   type Conn_HS_Slot_Array is array (Conn_Index) of HS_Pool_Slot;
   type HS_Pool_Array      is array (HS_Pool_Idx) of HS_Slot_Entry
     with Relaxed_Initialization;

   type HS_Pool_State is record
      Slot_Map     : Conn_HS_Slot_Array;
      High_Water   : HS_Pool_Slot;
      Slots        : HS_Pool_Array;
      Active_Count : HS_Pool_Slot;
   end record;

   function Is_Valid_HS_Pool (P : HS_Pool_State) return Boolean
   with Ghost;

   function Active_HS_Count (P : HS_Pool_State) return HS_Pool_Slot is
     (P.Active_Count);

   function Slot_Of (P : HS_Pool_State; Idx : Conn_Index) return HS_Pool_Slot is
     (P.Slot_Map (Idx));

   function Has_Saved_Init_Flight
     (P   : HS_Pool_State;
      Idx : Conn_Index) return Boolean
   with
     Pre => Is_Valid_HS_Pool (P);

   type HS_Slot_Bool_Array is array (HS_Pool_Idx) of Boolean with Ghost;

   function Saved_Init_Slot_Flags
     (P : HS_Pool_State) return HS_Slot_Bool_Array
   with
     Ghost,
     Global => null,
     Pre    => Is_Valid_HS_Pool (P);

   function Get_Initial_Continuation
     (P : HS_Pool_State; Idx : Conn_Index) return Raw_Datagram
   with Global => null, Pre => Is_Valid_HS_Pool (P);

   function Get_Flight
     (P   : HS_Pool_State;
      Idx : Conn_Index) return Saved_HS_Flight
   with
     Global => null,
     Pre    => Is_Valid_HS_Pool (P);

   procedure Init_HS_Pool (P : out HS_Pool_State) with
     Global => null,
     Post   => Is_Valid_HS_Pool (P)
       and then Active_HS_Count (P) = 0
       and then P.High_Water = 0
       and then (for all J in Conn_Index => Slot_Of (P, J) = 0);

   procedure Alloc_Slot_For_Conn
     (P     : in out HS_Pool_State;
      Idx   : Conn_Index;
      Found : out Boolean)
   with
     Global => null,
     Pre    => Is_Valid_HS_Pool (P),
     Post   => Is_Valid_HS_Pool (P)
       and then (if Found then Slot_Of (P, Idx) > 0 else Slot_Of (P, Idx) = 0)
       --  Isolation: no other connection's slot mapping changes.
       and then (for all J in Conn_Index =>
                   (if J /= Idx then P.Slot_Map (J) = P.Slot_Map'Old (J)))
       --  Availability: allocation always succeeds while the high-water mark has room.
       and then (if P.High_Water'Old < Max_HS_Pool_Slots then Found)
       and then P.High_Water >= P.High_Water'Old;

   procedure Release_Slot_For_Conn
     (P   : in out HS_Pool_State;
      Idx : Conn_Index)
   with
     Global => null,
     Pre    => Is_Valid_HS_Pool (P),
     Post   => Is_Valid_HS_Pool (P)
       and then Slot_Of (P, Idx) = 0
       and then (for all J in Conn_Index =>
                   (if J /= Idx then P.Slot_Map (J) = P.Slot_Map'Old (J)))
       and then P.High_Water = P.High_Water'Old
       and then P.Active_Count <= P.Active_Count'Old;

   procedure Set_Flight_Init
     (P   : in out HS_Pool_State;
      Idx : Conn_Index;
      Pkt : Datagram)
   with
     Global => null,
     Pre    => Is_Valid_HS_Pool (P) and then Slot_Of (P, Idx) > 0,
     Post   => Slot_Of (P, Idx) = Slot_Of (P, Idx)'Old
       and then Is_Valid_HS_Pool (P)
       and then P.Slot_Map = P.Slot_Map'Old
       and then P.High_Water = P.High_Water'Old
       and then P.Active_Count = P.Active_Count'Old
       and then Get_Flight (P, Idx) =
                  (Get_Flight (P, Idx)'Old with delta Init => From_Datagram (Pkt))
       and then (for all K in 1 .. P.High_Water =>
                   (if K /= Slot_Of (P, Idx) then
                      Saved_Init_Slot_Flags (P) (K) =
                        Saved_Init_Slot_Flags (P)'Old (K)));

   procedure Set_Flight_All
     (P        : in out HS_Pool_State;
      Idx      : Conn_Index;
      Out_Init : Datagram;
      Out_HS_1 : Datagram;
      Out_HS_2 : Datagram;
      Out_HS_3 : Datagram;
      Out_HS_4 : Datagram)
   with
     Global => null,
     Pre    => Is_Valid_HS_Pool (P) and then Slot_Of (P, Idx) > 0,
     Post   => Slot_Of (P, Idx) = Slot_Of (P, Idx)'Old
       and then Is_Valid_HS_Pool (P)
       and then P.Slot_Map = P.Slot_Map'Old
       and then P.High_Water = P.High_Water'Old
       and then P.Active_Count = P.Active_Count'Old
       and then Get_Flight (P, Idx) =
                  (Init => From_Datagram (Out_Init),
                   HS_1 => From_Datagram (Out_HS_1),
                   HS_2 => From_Datagram (Out_HS_2),
                   HS_3 => From_Datagram (Out_HS_3),
                   HS_4 => From_Datagram (Out_HS_4))
       and then (for all K in 1 .. P.High_Water =>
                   (if K /= Slot_Of (P, Idx) then
                      Saved_Init_Slot_Flags (P) (K) =
                        Saved_Init_Slot_Flags (P)'Old (K)));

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
   with
     Pre  => Is_Valid_HS_Pool (P)
       and then Slot_Of (P, Idx) > 0
       and then not Conn.Active
       and then TLS_Cfg.Cert_Len > 0
       and then TLS_Cfg.Cert_Len <= App_Max_Cert_Size
       and then Is_Valid_Server_Config (App_Cfg),
     Post => Slot_Of (P, Idx) = Slot_Of (P, Idx)'Old
       and then Is_Valid_HS_Pool (P)
       and then
       (if Status = Ok then
          Conn.Active
          and then Conn.Is_Server
          and then (Conn.State = QUIC_Handshake or else Conn.State = QUIC_Initial)
          and then (if Conn.State = QUIC_Handshake then
                      Out_Initial.Length >= 27 and then Out_Handshake.Length >= 27)
        else
          not Conn.Active);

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
   with
     Pre  => Is_Valid_HS_Pool (P)
       and then Slot_Of (P, Idx) > 0
       and then Conn.Active
       and then Conn.Is_Server
       and then Conn.State = QUIC_Initial
       and then TLS_Cfg.Cert_Len > 0
       and then TLS_Cfg.Cert_Len <= App_Max_Cert_Size
       and then Is_Valid_Server_Config (App_Cfg),
     Post => Slot_Of (P, Idx) = Slot_Of (P, Idx)'Old
       and then Is_Valid_HS_Pool (P)
       and then
       (if Status = Ok and then Conn.State = QUIC_Handshake then
          Conn.Active
          and then Conn.Is_Server
          and then Out_Initial.Length >= 27
          and then Out_Handshake.Length >= 27);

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
   with
     Pre  => Is_Valid_HS_Pool (P)
       and then Slot_Of (P, Idx) > 0
       and then Conn.Active
       and then Conn.Is_Server
       and then Conn.State = QUIC_Handshake
       and then Client_CA_DER'Length <= 4096,
     Post => Slot_Of (P, Idx) = Slot_Of (P, Idx)'Old
       and then Is_Valid_HS_Pool (P)
       and then
       (if Status = Ok then
          Conn.Active
          and then (Conn.State = QUIC_Established or else Conn.State = QUIC_Handshake)
          and then (if Conn.State = QUIC_Established then Conn_Peer (Conn) = Peer)
          and then Packet_Bytes <= In_Handshake.Length);

end Sparquic.HS_Pool;
