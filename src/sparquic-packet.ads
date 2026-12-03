pragma SPARK_Mode (On);

with Sparquic.Types; use Sparquic.Types;

package Sparquic.Packet is
   UDP_Protocol_Number : constant U32 := 17;

   type UDP_Header is record
      Source_Port : Port_Number := 0;
      Dest_Port   : Port_Number := 0;
      Length      : U16         := 0;
      Checksum    : U16         := 0;
   end record;

   Null_Header : constant UDP_Header :=
     (Source_Port => 0,
      Dest_Port   => 0,
      Length      => 0,
      Checksum    => 0);

   function High_Byte (V : U16) return Byte is
     (Byte (V / 256))
   with Global => null;

   function Low_Byte (V : U16) return Byte is
     (Byte (V mod 256))
   with Global => null;

   function Decode_U16_BE (Hi, Lo : Byte) return U16 is
     (U16 (Hi) * 256 + U16 (Lo))
   with
     Global => null,
     Post   => High_Byte (Decode_U16_BE'Result) = Hi
       and then Low_Byte (Decode_U16_BE'Result) = Lo;

   function Fold_Checksum (Acc : U32) return U16 is
     (not U16 ((((Acc and 16#FFFF#) + (Acc / 65536)) and 16#FFFF#)
               + (((Acc and 16#FFFF#) + (Acc / 65536)) / 65536)
               and 16#FFFF#))
   with Global => null;

   function IPv6_Words_Sum (A : IPv6_Address) return U32 is
     (U32 (Decode_U16_BE (A (1), A (2)))
      + U32 (Decode_U16_BE (A (3), A (4)))
      + U32 (Decode_U16_BE (A (5), A (6)))
      + U32 (Decode_U16_BE (A (7), A (8)))
      + U32 (Decode_U16_BE (A (9), A (10)))
      + U32 (Decode_U16_BE (A (11), A (12)))
      + U32 (Decode_U16_BE (A (13), A (14)))
      + U32 (Decode_U16_BE (A (15), A (16))))
   with Global => null;

   --  Platinum Ghost Specification of RFC 768 (IPv4) and RFC 8200 (IPv6) pseudo-header sum.
   function Spec_Pseudo_Header_Sum
     (Src_IP : IP_Address;
      Dst_IP : IP_Address;
      Len    : Datagram_Length) return U32
   is
     ((if Src_IP.Family = IPv4 then
         U32 (Decode_U16_BE (Src_IP.V4 (1), Src_IP.V4 (2)))
         + U32 (Decode_U16_BE (Src_IP.V4 (3), Src_IP.V4 (4)))
         + U32 (Decode_U16_BE (Dst_IP.V4 (1), Dst_IP.V4 (2)))
         + U32 (Decode_U16_BE (Dst_IP.V4 (3), Dst_IP.V4 (4)))
       else
         IPv6_Words_Sum (Src_IP.V6) + IPv6_Words_Sum (Dst_IP.V6))
      + UDP_Protocol_Number
      + U32 (Len))
   with
     Ghost,
     Pre => Src_IP.Family = Dst_IP.Family;

   function Spec_Words_Sum
     (Packet    : Byte_Array;
      Num_Words : Natural) return U32
   is
     (if Num_Words = 0 then 0
      else Spec_Words_Sum (Packet, Num_Words - 1)
           + (if Num_Words = 4 then 0
              else U32 (Decode_U16_BE
                          (Packet (2 * Num_Words - 1),
                           Packet (2 * Num_Words)))))
   with
     Ghost,
     Subprogram_Variant => (Decreases => Num_Words),
     Pre  => Packet'First = 1
       and then Packet'Length <= Max_Datagram_Size
       and then Num_Words <= Packet'Length / 2,
     Post => Spec_Words_Sum'Result <= U32 (Num_Words) * 16#FFFF#;

   function Spec_Raw_Sum
     (Src_IP : IP_Address;
      Dst_IP : IP_Address;
      Packet : Byte_Array) return U32
   is
     (Spec_Pseudo_Header_Sum (Src_IP, Dst_IP, Packet'Length)
      + Spec_Words_Sum (Packet, Packet'Length / 2)
      + (if Packet'Length mod 2 = 1
         then U32 (Decode_U16_BE (Packet (Packet'Last), 0))
         else 0))
   with
     Ghost,
     Pre => Src_IP.Family = Dst_IP.Family
       and then Packet'First = 1
       and then Packet'Length >= UDP_Header_Size
       and then Packet'Length <= Max_Datagram_Size;

   function Spec_Checksum
     (Src_IP : IP_Address;
      Dst_IP : IP_Address;
      Packet : Byte_Array) return U16
   is
     (if Fold_Checksum (Spec_Raw_Sum (Src_IP, Dst_IP, Packet)) = 0
      then 16#FFFF#
      else Fold_Checksum (Spec_Raw_Sum (Src_IP, Dst_IP, Packet)))
   with
     Ghost,
     Pre => Src_IP.Family = Dst_IP.Family
       and then Packet'First = 1
       and then Packet'Length >= UDP_Header_Size
       and then Packet'Length <= Max_Datagram_Size;

   --  RFC 768 (IPv4) / RFC 8200 (IPv6) ones'-complement UDP checksum.
   --  Returns 16#FFFF# if the computed ones'-complement sum is 0.
   function Compute_Checksum
     (Src_IP : IP_Address;
      Dst_IP : IP_Address;
      Packet : Byte_Array) return U16
   with
     Global => null,
     Pre    => Src_IP.Family = Dst_IP.Family
       and then Packet'First = 1
       and then Packet'Length >= UDP_Header_Size
       and then Packet'Length <= Max_Datagram_Size,
     Post   => Compute_Checksum'Result /= 0
       and then Compute_Checksum'Result = Spec_Checksum (Src_IP, Dst_IP, Packet);

   --  Platinum functional spec: encodes complete UDP packet for IPv4 or IPv6
   --  (header, byte-exact payload, zeroed unused tail, and RFC 768/8200 checksum).
   procedure Encode_UDP_Packet
     (Src_IP     : IP_Address;
      Dst_IP     : IP_Address;
      Src_Port   : Port_Number;
      Dst_Port   : Port_Number;
      Payload    : Byte_Array;
      Out_Packet : out Datagram;
      Status     : out Status_Code)
   with
     Global  => null,
     Depends => (Out_Packet => (Src_IP, Dst_IP, Src_Port, Dst_Port, Payload),
                 Status     => null),
     Pre     => Src_IP.Family = Dst_IP.Family
       and then Payload'Length <= Max_UDP_Payload_Size,
     Post    => Status = Ok
       and then Out_Packet.Length = UDP_Header_Size + Payload'Length
       and then Out_Packet.Data (1) = High_Byte (Src_Port)
       and then Out_Packet.Data (2) = Low_Byte (Src_Port)
       and then Out_Packet.Data (3) = High_Byte (Dst_Port)
       and then Out_Packet.Data (4) = Low_Byte (Dst_Port)
       and then Decode_U16_BE (Out_Packet.Data (1), Out_Packet.Data (2)) = Src_Port
       and then Decode_U16_BE (Out_Packet.Data (3), Out_Packet.Data (4)) = Dst_Port
       and then Decode_U16_BE (Out_Packet.Data (5), Out_Packet.Data (6)) =
                U16 (Out_Packet.Length)
       and then Decode_U16_BE (Out_Packet.Data (7), Out_Packet.Data (8)) /= 0
       and then Decode_U16_BE (Out_Packet.Data (7), Out_Packet.Data (8)) =
                Spec_Checksum
                  (Src_IP, Dst_IP, Out_Packet.Data (1 .. Out_Packet.Length))
       and then (for all I in 0 .. Payload'Length - 1 =>
                   Out_Packet.Data (UDP_Header_Size + 1 + I) =
                     Payload (Payload'First + I))
       and then Has_Zero_Unused_Tail (Out_Packet);

   --  Platinum Contract_Cases: exhaustive specification of header decoding.
   procedure Decode_UDP_Header
     (Packet : Datagram;
      Header : out UDP_Header;
      Status : out Status_Code)
   with
     Global         => null,
     Depends        => ((Header, Status) => Packet),
     Contract_Cases =>
       (Packet.Length < UDP_Header_Size =>
          Status = Invalid_Header and then Header = Null_Header,
        Packet.Length >= UDP_Header_Size
          and then (Natural (Decode_U16_BE (Packet.Data (5), Packet.Data (6))) < UDP_Header_Size
                    or else Natural (Decode_U16_BE (Packet.Data (5), Packet.Data (6))) > Packet.Length) =>
          Status = Invalid_Length and then Header = Null_Header,
        others =>
          Status = Ok
          and then Header =
            (Source_Port => Decode_U16_BE (Packet.Data (1), Packet.Data (2)),
             Dest_Port   => Decode_U16_BE (Packet.Data (3), Packet.Data (4)),
             Length      => Decode_U16_BE (Packet.Data (5), Packet.Data (6)),
             Checksum    => Decode_U16_BE (Packet.Data (7), Packet.Data (8)))
          and then Natural (Header.Length) >= UDP_Header_Size
          and then Natural (Header.Length) <= Packet.Length);

   --  Platinum Contract_Cases: exhaustive specification of header + checksum verification.
   --  Enforces RFC 8200 Section 8.1: zero UDP checksum is rejected for IPv6, optional for IPv4.
   procedure Verify_UDP_Packet
     (Src_IP         : IP_Address;
      Dst_IP         : IP_Address;
      Packet         : Datagram;
      Header         : out UDP_Header;
      Payload_Offset : out Buffer_Index;
      Payload_Len    : out Datagram_Length;
      Status         : out Status_Code)
   with
     Global         => null,
     Depends        => (Payload_Offset        => null,
                        Header                => Packet,
                        (Payload_Len, Status) => (Src_IP, Dst_IP, Packet)),
     Pre            => Src_IP.Family = Dst_IP.Family,
     Contract_Cases =>
       (Packet.Length < UDP_Header_Size =>
          Status = Invalid_Header
          and then Header = Null_Header
          and then Payload_Offset = UDP_Header_Size + 1
          and then Payload_Len = 0,
        Packet.Length >= UDP_Header_Size
          and then (Natural (Decode_U16_BE (Packet.Data (5), Packet.Data (6))) < UDP_Header_Size
                    or else Natural (Decode_U16_BE (Packet.Data (5), Packet.Data (6))) > Packet.Length) =>
          Status = Invalid_Length
          and then Header = Null_Header
          and then Payload_Offset = UDP_Header_Size + 1
          and then Payload_Len = 0,
        Packet.Length >= UDP_Header_Size
          and then Natural (Decode_U16_BE (Packet.Data (5), Packet.Data (6))) >= UDP_Header_Size
          and then Natural (Decode_U16_BE (Packet.Data (5), Packet.Data (6))) <= Packet.Length
          and then ((Src_IP.Family = IPv6
                     and then Decode_U16_BE (Packet.Data (7), Packet.Data (8)) = 0)
                    or else
                    (Decode_U16_BE (Packet.Data (7), Packet.Data (8)) /= 0
                     and then Decode_U16_BE (Packet.Data (7), Packet.Data (8)) /=
                              Spec_Checksum
                                (Src_IP,
                                 Dst_IP,
                                 Packet.Data (1 .. Natural (Decode_U16_BE (Packet.Data (5), Packet.Data (6))))))) =>
          Status = Invalid_Checksum
          and then Header =
            (Source_Port => Decode_U16_BE (Packet.Data (1), Packet.Data (2)),
             Dest_Port   => Decode_U16_BE (Packet.Data (3), Packet.Data (4)),
             Length      => Decode_U16_BE (Packet.Data (5), Packet.Data (6)),
             Checksum    => Decode_U16_BE (Packet.Data (7), Packet.Data (8)))
          and then Payload_Offset = UDP_Header_Size + 1
          and then Payload_Len = 0,
        others =>
          Status = Ok
          and then Header =
            (Source_Port => Decode_U16_BE (Packet.Data (1), Packet.Data (2)),
             Dest_Port   => Decode_U16_BE (Packet.Data (3), Packet.Data (4)),
             Length      => Decode_U16_BE (Packet.Data (5), Packet.Data (6)),
             Checksum    => Decode_U16_BE (Packet.Data (7), Packet.Data (8)))
          and then Payload_Offset = UDP_Header_Size + 1
          and then Payload_Len = Natural (Header.Length) - UDP_Header_Size
          and then Payload_Offset + Payload_Len - 1 = Natural (Header.Length));

   --  Platinum Ghost Lemma: Encode_UDP_Packet followed by Verify_UDP_Packet
   --  always succeeds for BOTH IPv4 and IPv6 and recovers exact header and payload.
   procedure Lemma_Encode_Verify_Roundtrip
     (Src_IP   : IP_Address;
      Dst_IP   : IP_Address;
      Src_Port : Port_Number;
      Dst_Port : Port_Number;
      Payload  : Byte_Array)
   with
     Ghost,
     Global => null,
     Pre    => Src_IP.Family = Dst_IP.Family
       and then Payload'Length <= Max_UDP_Payload_Size;

   --  Ghost verification of RFC 768 (IPv4) and RFC 8200 (IPv6) pseudo-header
   --  and even/odd/empty payload checksum vectors against independent constants.
   procedure Lemma_RFC_Checksum_Vectors
   with Ghost, Global => null;

end Sparquic.Packet;
