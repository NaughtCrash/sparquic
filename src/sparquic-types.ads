pragma SPARK_Mode (On);

package Sparquic.Types is
   type Byte is mod 2**8;
   type U16  is mod 2**16;
   type U32  is mod 2**32;
   type U64  is mod 2**64;

   subtype Port_Number is U16;

   type Address_Family is (IPv4, IPv6);

   type IPv4_Address is array (1 .. 4) of Byte;
   type IPv6_Address is array (1 .. 16) of Byte;

   Loopback_IPv4 : constant IPv4_Address := [127, 0, 0, 1];
   Any_IPv4      : constant IPv4_Address := [0, 0, 0, 0];

   Loopback_IPv6 : constant IPv6_Address :=
     [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
   Any_IPv6      : constant IPv6_Address := [others => 0];

   type IP_Address (Family : Address_Family := IPv4) is record
      case Family is
         when IPv4 =>
            V4 : IPv4_Address := Any_IPv4;
         when IPv6 =>
            V6 : IPv6_Address := Any_IPv6;
      end case;
   end record;

   Loopback_V4_Addr : constant IP_Address := (Family => IPv4, V4 => Loopback_IPv4);
   Any_V4_Addr      : constant IP_Address := (Family => IPv4, V4 => Any_IPv4);
   Loopback_V6_Addr : constant IP_Address := (Family => IPv6, V6 => Loopback_IPv6);
   Any_V6_Addr      : constant IP_Address := (Family => IPv6, V6 => Any_IPv6);

   Default_Server_Port : constant Port_Number := 4433;

   type Endpoint is record
      Addr : IP_Address  := Any_V4_Addr;
      Port : Port_Number := 0;
   end record;

   Null_Endpoint : constant Endpoint := (Addr => Any_V4_Addr, Port => 0);

   --  Flat non-discriminated endpoint storage for lazy zero-fault .bss arrays.
   type Flat_Endpoint is record
      Family : Address_Family;
      V4     : IPv4_Address;
      V6     : IPv6_Address;
      Port   : Port_Number;
   end record;

   Null_Flat_Endpoint : constant Flat_Endpoint :=
     (Family => IPv4,
      V4     => Any_IPv4,
      V6     => Any_IPv6,
      Port   => 0);

   function To_Endpoint (F : Flat_Endpoint) return Endpoint is
     (case F.Family is
         when IPv4 => (Addr => (Family => IPv4, V4 => F.V4), Port => F.Port),
         when IPv6 => (Addr => (Family => IPv6, V6 => F.V6), Port => F.Port))
   with Inline;

   function From_Endpoint (E : Endpoint) return Flat_Endpoint is
     (case E.Addr.Family is
         when IPv4 => (Family => IPv4, V4 => E.Addr.V4, V6 => Any_IPv6, Port => E.Port),
         when IPv6 => (Family => IPv6, V4 => Any_IPv4, V6 => E.Addr.V6, Port => E.Port))
   with Inline;

   --  1500 bytes accommodates RFC 9000's 1200-byte minimum QUIC Initial datagram
   Max_Datagram_Size     : constant := 1500;
   Min_QUIC_Initial_Size : constant := 1200;
   UDP_Header_Size       : constant := 8;
   Max_UDP_Payload_Size  : constant := Max_Datagram_Size - UDP_Header_Size;

   subtype Buffer_Index    is Positive range 1 .. Max_Datagram_Size;
   subtype Datagram_Length is Natural  range 0 .. Max_Datagram_Size;

   type Byte_Array is array (Positive range <>) of Byte;
   subtype Datagram_Buffer is Byte_Array (Buffer_Index);

   type Datagram is record
      Length : Datagram_Length := 0;
      Data   : Datagram_Buffer := [others => 0];
   end record;

   Empty_Datagram : constant Datagram :=
     (Length => 0,
      Data   => [others => 0]);

   type Status_Code is
     (Ok,
      Invalid_Header,
      Invalid_Length,
      Invalid_Checksum,
      Auth_Failed,
      Buffer_Too_Small,
      Table_Full,
      Peer_Not_Found,
      IO_Error,
      Timeout,
      Closed);

   --  QUIC-ready transport state (for future RFC 9000 extension)
   type Session_State is
     (Idle,
      Active_UDP,
      QUIC_Initial,
      QUIC_Handshake,
      QUIC_Established,
      Draining);

   --  RFC 3168 / RFC 9000 §13.4 Explicit Congestion Notification codepoints
   type ECN_Codepoint is
     (ECN_Not_ECT,
      ECN_ECT1,
      ECN_ECT0,
      ECN_CE);

   --  RFC 9000 Section 17.2: QUIC Long Header has Form bit (0x80) and Fixed bit (0x40) set.
   function Is_QUIC_Long_Header (D : Datagram) return Boolean is
     (D.Length >= 1 and then (D.Data (1) and 16#C0#) = 16#C0#);

   function Saturating_Add (A, B : U64) return U64 is
     (if U64'Last - A < B then U64'Last else A + B);

   --  Specification predicate: D's active bytes match ASCII string S byte-for-byte.
   function Matches_String (D : Datagram; S : String) return Boolean is
     (D.Length = S'Length
      and then
        (for all I in 0 .. S'Length - 1 =>
           D.Data (1 + I) = Byte (Character'Pos (S (S'First + I)))))
   with
     Pre => S'Length <= Max_Datagram_Size;

   --  Specification predicate: byte-for-byte equality on active datagram payloads.
   function Datagrams_Equal (A, B : Datagram) return Boolean is
     (A.Length = B.Length
      and then (for all I in 1 .. A.Length => A.Data (I) = B.Data (I)));

end Sparquic.Types;
