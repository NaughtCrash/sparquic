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

   --  Canonical normalization invariant for Flat_Endpoint:
   --  the inactive address-family array is zeroed (Any_IPv6 for IPv4, Any_IPv4 for IPv6).
   function Is_Normalized_Flat_Endpoint (F : Flat_Endpoint) return Boolean is
     (case F.Family is
         when IPv4 => F.V6 = Any_IPv6,
         when IPv6 => F.V4 = Any_IPv4)
   with Ghost, Global => null;

   function To_Endpoint (F : Flat_Endpoint) return Endpoint is
     (case F.Family is
         when IPv4 => (Addr => (Family => IPv4, V4 => F.V4), Port => F.Port),
         when IPv6 => (Addr => (Family => IPv6, V6 => F.V6), Port => F.Port))
   with
     Inline,
     Global => null,
     Post   => To_Endpoint'Result.Addr.Family = F.Family
       and then To_Endpoint'Result.Port = F.Port
       and then (if F.Family = IPv4
                 then To_Endpoint'Result.Addr.V4 = F.V4
                 else To_Endpoint'Result.Addr.V6 = F.V6);

   function From_Endpoint (E : Endpoint) return Flat_Endpoint is
     (case E.Addr.Family is
         when IPv4 => (Family => IPv4, V4 => E.Addr.V4, V6 => Any_IPv6, Port => E.Port),
         when IPv6 => (Family => IPv6, V4 => Any_IPv4, V6 => E.Addr.V6, Port => E.Port))
   with
     Inline,
     Global => null,
     Post   => Is_Normalized_Flat_Endpoint (From_Endpoint'Result)
       and then From_Endpoint'Result.Family = E.Addr.Family
       and then From_Endpoint'Result.Port = E.Port
       and then To_Endpoint (From_Endpoint'Result) = E;

   --  Round-trip corollary: normalizing via From_Endpoint(To_Endpoint(F)) is the
   --  identity on normalized Flat_Endpoint values and zeroes only the unused family.
   function Endpoints_Equivalent (F : Flat_Endpoint; E : Endpoint) return Boolean is
     (To_Endpoint (F) = E
      and then (Is_Normalized_Flat_Endpoint (F) = (F = From_Endpoint (E))))
   with
     Ghost,
     Global => null,
     Post   => (if To_Endpoint (F) = E then Endpoints_Equivalent'Result);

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
   --  Depends strictly on the first active payload byte (when Length >= 1), never on unused tail.
   function Is_QUIC_Long_Header (D : Datagram) return Boolean is
     (D.Length >= 1 and then (D.Data (1) and 16#C0#) = 16#C0#)
   with
     Global => null,
     Post   => Is_QUIC_Long_Header'Result =
                 (D.Length >= 1 and then D.Data (1) >= 16#C0#);

   --  Monotonic saturating 64-bit addition with exact overflow-boundary semantics.
   function Saturating_Add (A, B : U64) return U64 is
     (if U64'Last - A < B then U64'Last else A + B)
   with
     Global         => null,
     Contract_Cases =>
       (B > U64'Last - A =>
          Saturating_Add'Result = U64'Last
          and then Saturating_Add'Result >= A
          and then Saturating_Add'Result >= B,
        others =>
          Saturating_Add'Result = A + B
          and then Saturating_Add'Result - A = B
          and then Saturating_Add'Result >= A
          and then Saturating_Add'Result >= B);

   --  Distinguishes valid active payload bytes (1 .. D.Length) from the unused
   --  buffer tail (D.Length + 1 .. Max_Datagram_Size). Performance-sensitive
   --  receive paths need only initialize 1 .. D.Length; deterministic builders
   --  that zero-fill establish Has_Zero_Unused_Tail (D).
   function Has_Zero_Unused_Tail (D : Datagram) return Boolean is
     (for all I in D.Length + 1 .. Max_Datagram_Size => D.Data (I) = 0)
   with Ghost, Global => null;

   --  Byte-slice logical equality over explicit active lengths, ignoring unused tails.
   function Payload_Slice_Equal
     (A     : Byte_Array;
      A_Len : Natural;
      B     : Byte_Array;
      B_Len : Natural) return Boolean
   is
     (A_Len = B_Len
      and then (for all I in 0 .. A_Len - 1 =>
                  A (A'First + I) = B (B'First + I)))
   with
     Ghost,
     Global => null,
     Pre    => A_Len <= A'Length
       and then B_Len <= B'Length
       and then (A_Len = 0 or else A'First <= Positive'Last - (A_Len - 1))
       and then (B_Len = 0 or else B'First <= Positive'Last - (B_Len - 1));

   --  Specification predicate: D's active bytes (1 .. D.Length) match ASCII string S
   --  byte-for-byte, independent of D.Data (D.Length + 1 .. Max_Datagram_Size).
   function Matches_String (D : Datagram; S : String) return Boolean is
     (D.Length = S'Length
      and then
        (for all I in 0 .. S'Length - 1 =>
           D.Data (1 + I) = Byte (Character'Pos (S (S'First + I)))))
   with
     Global => null,
     Pre    => S'Length <= Max_Datagram_Size;

   --  Specification predicate: logical payload equality on active bytes (1 .. Length),
   --  independent of any uninitialized or nonzero bytes in the unused buffer tail.
   function Datagrams_Equal (A, B : Datagram) return Boolean is
     (A.Length = B.Length
      and then (for all I in 1 .. A.Length => A.Data (I) = B.Data (I)))
   with
     Global => null,
     Post   => Datagrams_Equal'Result =
                 Payload_Slice_Equal (A.Data, A.Length, B.Data, B.Length)
       and then (if A = B then Datagrams_Equal'Result)
       and then (if Datagrams_Equal'Result
                    and then Has_Zero_Unused_Tail (A)
                    and then Has_Zero_Unused_Tail (B)
                 then A = B);

end Sparquic.Types;
