pragma SPARK_Mode (On);

package body Sparquic.Packet is

   --  Ghost Lemma: Spec_Words_Sum ignores bytes 7..8 (word 4).
   procedure Lemma_Words_Sum_Ignores_Csum
     (A, B      : Byte_Array;
      Num_Words : Natural)
   with
     Ghost,
     Subprogram_Variant => (Decreases => Num_Words),
     Pre  => A'First = 1
       and then B'First = 1
       and then A'Length = B'Length
       and then A'Length <= Max_Datagram_Size
       and then Num_Words <= A'Length / 2
       and then (for all I in A'Range =>
                   (if I /= 7 and I /= 8 then A (I) = B (I))),
     Post => Spec_Words_Sum (A, Num_Words) = Spec_Words_Sum (B, Num_Words)
   is
   begin
      if Num_Words > 0 then
         Lemma_Words_Sum_Ignores_Csum (A, B, Num_Words - 1);
      end if;
   end Lemma_Words_Sum_Ignores_Csum;

   function Compute_Checksum
     (Src_IP : IP_Address;
      Dst_IP : IP_Address;
      Packet : Byte_Array) return U16
   is
      Num_Words : constant Natural := Packet'Length / 2;
      Sum       : U32 := 0;
      Res       : U16;
   begin
      if Src_IP.Family = IPv4 then
         Sum := Sum + U32 (Decode_U16_BE (Src_IP.V4 (1), Src_IP.V4 (2)));
         Sum := Sum + U32 (Decode_U16_BE (Src_IP.V4 (3), Src_IP.V4 (4)));
         Sum := Sum + U32 (Decode_U16_BE (Dst_IP.V4 (1), Dst_IP.V4 (2)));
         Sum := Sum + U32 (Decode_U16_BE (Dst_IP.V4 (3), Dst_IP.V4 (4)));
      else
         Sum := IPv6_Words_Sum (Src_IP.V6) + IPv6_Words_Sum (Dst_IP.V6);
      end if;

      Sum := Sum + UDP_Protocol_Number;
      Sum := Sum + U32 (Packet'Length);

      for W in 1 .. Num_Words loop
         if W /= 4 then
            Sum := Sum + U32 (Decode_U16_BE (Packet (2 * W - 1), Packet (2 * W)));
         end if;
         pragma Loop_Invariant
           (Sum = Spec_Pseudo_Header_Sum (Src_IP, Dst_IP, Packet'Length)
                  + Spec_Words_Sum (Packet, W));
      end loop;

      pragma Assert
        (Sum = Spec_Pseudo_Header_Sum (Src_IP, Dst_IP, Packet'Length)
               + Spec_Words_Sum (Packet, Packet'Length / 2));

      if Packet'Length mod 2 = 1 then
         Sum := Sum + U32 (Decode_U16_BE (Packet (Packet'Last), 0));
      end if;

      pragma Assert (Sum = Spec_Raw_Sum (Src_IP, Dst_IP, Packet));

      Res := Fold_Checksum (Sum);
      if Res = 0 then
         return 16#FFFF#;
      else
         return Res;
      end if;
   end Compute_Checksum;

   procedure Encode_UDP_Packet
     (Src_IP     : IP_Address;
      Dst_IP     : IP_Address;
      Src_Port   : Port_Number;
      Dst_Port   : Port_Number;
      Payload    : Byte_Array;
      Out_Packet : out Datagram;
      Status     : out Status_Code)
   is
      Total_Len : constant Datagram_Length := UDP_Header_Size + Payload'Length;
      Len_U16   : constant U16 := U16 (Total_Len);
      Csum      : U16;
      Pre_Csum  : Byte_Array (1 .. Total_Len) with Ghost;
   begin
      Out_Packet := Empty_Datagram;
      Out_Packet.Length := Total_Len;

      Out_Packet.Data (1) := High_Byte (Src_Port);
      Out_Packet.Data (2) := Low_Byte (Src_Port);
      Out_Packet.Data (3) := High_Byte (Dst_Port);
      Out_Packet.Data (4) := Low_Byte (Dst_Port);
      Out_Packet.Data (5) := High_Byte (Len_U16);
      Out_Packet.Data (6) := Low_Byte (Len_U16);
      Out_Packet.Data (7) := 0;
      Out_Packet.Data (8) := 0;

      for I in 0 .. Payload'Length - 1 loop
         Out_Packet.Data (UDP_Header_Size + 1 + I) := Payload (Payload'First + I);
         pragma Loop_Invariant
           (Out_Packet.Length = Total_Len
            and then Out_Packet.Data (1) = High_Byte (Src_Port)
            and then Out_Packet.Data (2) = Low_Byte (Src_Port)
            and then Out_Packet.Data (3) = High_Byte (Dst_Port)
            and then Out_Packet.Data (4) = Low_Byte (Dst_Port)
            and then Out_Packet.Data (5) = High_Byte (Len_U16)
            and then Out_Packet.Data (6) = Low_Byte (Len_U16)
            and then (for all J in 0 .. I =>
                        Out_Packet.Data (UDP_Header_Size + 1 + J) =
                          Payload (Payload'First + J))
            and then (for all J in Total_Len + 1 .. Max_Datagram_Size =>
                        Out_Packet.Data (J) = 0));
      end loop;

      Pre_Csum := Out_Packet.Data (1 .. Total_Len);
      Csum := Compute_Checksum
        (Src_IP => Src_IP,
         Dst_IP => Dst_IP,
         Packet => Out_Packet.Data (1 .. Total_Len));
      pragma Assert (Pre_Csum = Out_Packet.Data (1 .. Total_Len));
      pragma Assert (Csum = Spec_Checksum (Src_IP, Dst_IP, Pre_Csum));

      Out_Packet.Data (7) := High_Byte (Csum);
      Out_Packet.Data (8) := Low_Byte (Csum);
      pragma Assert (Decode_U16_BE (Out_Packet.Data (7), Out_Packet.Data (8)) = Csum);

      Lemma_Words_Sum_Ignores_Csum
        (A         => Pre_Csum,
         B         => Out_Packet.Data (1 .. Total_Len),
         Num_Words => Total_Len / 2);
      pragma Assert
        (if Total_Len mod 2 = 1 then
           Total_Len >= 9 and then Pre_Csum (Total_Len) = Out_Packet.Data (Total_Len));
      pragma Assert
        (Spec_Raw_Sum (Src_IP, Dst_IP, Pre_Csum) =
           Spec_Raw_Sum (Src_IP, Dst_IP, Out_Packet.Data (1 .. Total_Len)));
      pragma Assert
        (Spec_Checksum (Src_IP, Dst_IP, Pre_Csum) =
           Spec_Checksum (Src_IP, Dst_IP, Out_Packet.Data (1 .. Total_Len)));

      Status := Ok;
   end Encode_UDP_Packet;

   procedure Decode_UDP_Header
     (Packet : Datagram;
      Header : out UDP_Header;
      Status : out Status_Code)
   is
      Parsed_Len : U16;
   begin
      Header := Null_Header;

      if Packet.Length < UDP_Header_Size then
         Status := Invalid_Header;
         return;
      end if;

      Parsed_Len := Decode_U16_BE (Packet.Data (5), Packet.Data (6));
      if Natural (Parsed_Len) < UDP_Header_Size
        or else Natural (Parsed_Len) > Packet.Length
      then
         Status := Invalid_Length;
         return;
      end if;

      Header :=
        (Source_Port => Decode_U16_BE (Packet.Data (1), Packet.Data (2)),
         Dest_Port   => Decode_U16_BE (Packet.Data (3), Packet.Data (4)),
         Length      => Parsed_Len,
         Checksum    => Decode_U16_BE (Packet.Data (7), Packet.Data (8)));
      Status := Ok;
   end Decode_UDP_Header;

   procedure Verify_UDP_Packet
     (Src_IP         : IP_Address;
      Dst_IP         : IP_Address;
      Packet         : Datagram;
      Header         : out UDP_Header;
      Payload_Offset : out Buffer_Index;
      Payload_Len    : out Datagram_Length;
      Status         : out Status_Code)
   is
      Expected_Csum : U16;
      UDP_Len       : Datagram_Length;
   begin
      Payload_Offset := UDP_Header_Size + 1;
      Payload_Len    := 0;

      Decode_UDP_Header (Packet, Header, Status);
      if Status /= Ok then
         return;
      end if;

      UDP_Len := Datagram_Length (Header.Length);

      if Header.Checksum = 0 then
         --  RFC 8200 Section 8.1: UDP checksum is mandatory in IPv6.
         if Src_IP.Family = IPv6 then
            Status := Invalid_Checksum;
            return;
         end if;
      else
         Expected_Csum := Compute_Checksum
           (Src_IP => Src_IP,
            Dst_IP => Dst_IP,
            Packet => Packet.Data (1 .. UDP_Len));
         if Expected_Csum /= Header.Checksum then
            Status := Invalid_Checksum;
            return;
         end if;
      end if;

      Payload_Len := UDP_Len - UDP_Header_Size;
      Status := Ok;
   end Verify_UDP_Packet;

   procedure Lemma_Encode_Verify_Roundtrip
     (Src_IP   : IP_Address;
      Dst_IP   : IP_Address;
      Src_Port : Port_Number;
      Dst_Port : Port_Number;
      Payload  : Byte_Array)
   is
      Pkt    : Datagram;
      Hdr    : UDP_Header;
      Off    : Buffer_Index;
      Len    : Datagram_Length;
      Status : Status_Code;
   begin
      Encode_UDP_Packet (Src_IP, Dst_IP, Src_Port, Dst_Port, Payload, Pkt, Status);
      pragma Assert (Status = Ok);

      Verify_UDP_Packet (Src_IP, Dst_IP, Pkt, Hdr, Off, Len, Status);
      pragma Assert (Status = Ok);
      pragma Assert (Hdr.Source_Port = Src_Port);
      pragma Assert (Hdr.Dest_Port = Dst_Port);
      pragma Assert (Off = UDP_Header_Size + 1);
      pragma Assert (Len = Payload'Length);
      pragma Assert
        (for all I in 0 .. Payload'Length - 1 =>
           Pkt.Data (Off + I) = Payload (Payload'First + I));
   end Lemma_Encode_Verify_Roundtrip;

   procedure Lemma_RFC_Checksum_Vectors is
      procedure Unfold_Words (P : Byte_Array) with
        Ghost,
        Pre  => P'First = 1 and then P'Length in 8 .. 13,
        Post => Spec_Words_Sum (P, P'Length / 2) =
          U32 (Decode_U16_BE (P (1), P (2)))
          + U32 (Decode_U16_BE (P (3), P (4)))
          + U32 (Decode_U16_BE (P (5), P (6)))
          + (if P'Length >= 10 then U32 (Decode_U16_BE (P (9), P (10))) else 0)
          + (if P'Length >= 12 then U32 (Decode_U16_BE (P (11), P (12))) else 0)
      is
      begin
         pragma Assert (Spec_Words_Sum (P, 0) = 0);
         pragma Assert (Spec_Words_Sum (P, 1) = U32 (Decode_U16_BE (P (1), P (2))));
         pragma Assert
           (Spec_Words_Sum (P, 2) =
              Spec_Words_Sum (P, 1) + U32 (Decode_U16_BE (P (3), P (4))));
         pragma Assert
           (Spec_Words_Sum (P, 3) =
              Spec_Words_Sum (P, 2) + U32 (Decode_U16_BE (P (5), P (6))));
         pragma Assert (Spec_Words_Sum (P, 4) = Spec_Words_Sum (P, 3));
         if P'Length >= 10 then
            pragma Assert
              (Spec_Words_Sum (P, 5) =
                 Spec_Words_Sum (P, 4) + U32 (Decode_U16_BE (P (9), P (10))));
         end if;
         if P'Length >= 12 then
            pragma Assert
              (Spec_Words_Sum (P, 6) =
                 Spec_Words_Sum (P, 5) + U32 (Decode_U16_BE (P (11), P (12))));
         end if;
      end Unfold_Words;

      V4_A   : constant IP_Address := (Family => IPv4, V4 => [192, 0, 2, 1]);
      V4_B   : constant IP_Address := (Family => IPv4, V4 => [192, 0, 2, 2]);
      V4_10A : constant IP_Address := (Family => IPv4, V4 => [10, 0, 0, 1]);
      V4_10B : constant IP_Address := (Family => IPv4, V4 => [10, 0, 0, 2]);
      V6_1   : constant IP_Address :=
        (Family => IPv6,
         V6     => [16#20#, 16#01#, 16#0D#, 16#B8#, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
      V6_2   : constant IP_Address :=
        (Family => IPv6,
         V6     => [16#20#, 16#01#, 16#0D#, 16#B8#, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
      P1 : constant Byte_Array (1 .. 12) :=
        [16#13#, 16#88#, 16#11#, 16#51#, 0, 12, 0, 0,
         Character'Pos ('T'), Character'Pos ('E'),
         Character'Pos ('S'), Character'Pos ('T')];
      P2 : constant Byte_Array (1 .. 13) :=
        [16#C8#, 16#22#, 16#11#, 16#51#, 0, 13, 0, 0,
         Character'Pos ('H'), Character'Pos ('e'), Character'Pos ('l'),
         Character'Pos ('l'), Character'Pos ('o')];
      P3 : constant Byte_Array (1 .. 8) :=
        [16#04#, 16#D2#, 16#11#, 16#51#, 0, 8, 0, 0];
      P4 : constant Byte_Array (1 .. 12) :=
        [16#13#, 16#88#, 16#11#, 16#51#, 0, 12, 0, 0,
         Character'Pos ('Q'), Character'Pos ('U'),
         Character'Pos ('I'), Character'Pos ('C')];
      P5 : constant Byte_Array (1 .. 13) :=
        [16#C8#, 16#23#, 16#11#, 16#51#, 0, 13, 0, 0,
         Character'Pos ('H'), Character'Pos ('e'), Character'Pos ('l'),
         Character'Pos ('l'), Character'Pos ('o')];
      P6 : constant Byte_Array (1 .. 8) :=
        [16#11#, 16#51#, 16#11#, 16#51#, 0, 8, 0, 0];

      procedure V1 with
        Ghost,
        Post =>
          Spec_Checksum (V4_A, V4_B, P1) = 16#AF5F#
          and then Compute_Checksum (V4_A, V4_B, P1) = 16#AF5F#;
      procedure V1 is
      begin
         Unfold_Words (P1);
      end V1;

      procedure V2 with
        Ghost,
        Post =>
          Spec_Checksum (Loopback_V4_Addr, Loopback_V4_Addr, P2) = 16#048C#
          and then Compute_Checksum (Loopback_V4_Addr, Loopback_V4_Addr, P2) = 16#048C#;
      procedure V2 is
      begin
         Unfold_Words (P2);
      end V2;

      procedure V3 with
        Ghost,
        Post =>
          Spec_Checksum (V4_10A, V4_10B, P3) = 16#D5B8#
          and then Compute_Checksum (V4_10A, V4_10B, P3) = 16#D5B8#;
      procedure V3 is
      begin
         Unfold_Words (P3);
      end V3;

      procedure V4 with
        Ghost,
        Post =>
          Spec_Checksum (V6_1, V6_2, P4) = 16#E4EF#
          and then Compute_Checksum (V6_1, V6_2, P4) = 16#E4EF#;
      procedure V4 is
      begin
         Unfold_Words (P4);
      end V4;

      procedure V5 with
        Ghost,
        Post =>
          Spec_Checksum (Loopback_V6_Addr, Loopback_V6_Addr, P5) = 16#028C#
          and then Compute_Checksum (Loopback_V6_Addr, Loopback_V6_Addr, P5) = 16#028C#;
      procedure V5 is
      begin
         Unfold_Words (P5);
      end V5;

      procedure V6 with
        Ghost,
        Post =>
          Spec_Checksum (Loopback_V6_Addr, Loopback_V6_Addr, P6) = 16#DD3A#
          and then Compute_Checksum (Loopback_V6_Addr, Loopback_V6_Addr, P6) = 16#DD3A#;
      procedure V6 is
      begin
         Unfold_Words (P6);
      end V6;
   begin
      V1; V2; V3; V4; V5; V6;
   end Lemma_RFC_Checksum_Vectors;

end Sparquic.Packet;
