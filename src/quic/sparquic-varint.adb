pragma SPARK_Mode (On);

with Interfaces;
with SPARK.Lemmas.Mod64_Arithmetic;

package body Sparquic.VarInt is

   procedure Encode
     (Value   : VarInt_Value;
      Buf     : in out Byte_Array;
      Offset  : Positive;
      Written : out Natural;
      Status  : out Status_Code)
   is
      Len : constant VarInt_Length := Encoded_Length (Value);
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Len then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      case Len is
         when 1 =>
            Buf (Offset) := Byte (Value);

         when 2 =>
            Buf (Offset)     := Byte (16#40#) or Byte (Value / 2**8);
            Buf (Offset + 1) := Byte (Value mod 2**8);

         when 4 =>
            Buf (Offset)     := Byte (16#80#) or Byte (Value / 2**24);
            Buf (Offset + 1) := Byte ((Value / 2**16) mod 2**8);
            Buf (Offset + 2) := Byte ((Value / 2**8) mod 2**8);
            Buf (Offset + 3) := Byte (Value mod 2**8);

         when others =>
            Buf (Offset)     := Byte (16#C0#) or Byte (Value / 2**56);
            Buf (Offset + 1) := Byte ((Value / 2**48) mod 2**8);
            Buf (Offset + 2) := Byte ((Value / 2**40) mod 2**8);
            Buf (Offset + 3) := Byte ((Value / 2**32) mod 2**8);
            Buf (Offset + 4) := Byte ((Value / 2**24) mod 2**8);
            Buf (Offset + 5) := Byte ((Value / 2**16) mod 2**8);
            Buf (Offset + 6) := Byte ((Value / 2**8) mod 2**8);
            Buf (Offset + 7) := Byte (Value mod 2**8);
      end case;

      Written := Len;
      Status  := Ok;
   end Encode;

   procedure Decode
     (Buf      : Byte_Array;
      Offset   : Positive;
      Limit    : Natural;
      Value    : out VarInt_Value;
      Consumed : out Natural;
      Status   : out Status_Code)
   is
      Len : VarInt_Length;
   begin
      Value    := 0;
      Consumed := 0;

      if Offset > Limit then
         Status := Buffer_Too_Small;
         return;
      end if;

      Len := Prefix_Length (Buf (Offset));
      if Limit - Offset + 1 < Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      Value    := Spec_Decode_Value (Buf, Offset);
      Consumed := Len;
      Status   := Ok;
   end Decode;

   procedure Lemma_VarInt_Roundtrip
     (Value  : VarInt_Value;
      Offset : Buffer_Index)
   is
      Buf      : Datagram_Buffer := [others => 0];
      Written  : Natural;
      Decoded  : VarInt_Value;
      Consumed : Natural;
      Status   : Status_Code;
   begin
      Encode (Value, Buf, Offset, Written, Status);
      pragma Assert (Status = Ok);
      pragma Assert (Written = Encoded_Length (Value));

      SPARK.Lemmas.Mod64_Arithmetic.Lemma_Div_Is_Monotonic
        (Val1  => Interfaces.Unsigned_64 (Value),
         Val2  => Interfaces.Unsigned_64 (Max_VarInt),
         Denom => 256);

      Decode (Buf, Offset, Offset + Written - 1, Decoded, Consumed, Status);
      pragma Assert (Status = Ok);
      pragma Assert (Decoded = Value);
      pragma Assert (Consumed = Written);
   end Lemma_VarInt_Roundtrip;

   procedure Lemma_VarInt_Nonminimal_Decode
     (Value : VarInt_Value; Width : VarInt_Length)
   is
      Buf      : Byte_Array (1 .. 8) := [others => 0];
      Decoded  : VarInt_Value;
      Consumed : Natural;
      Status   : Status_Code;
   begin
      case Width is
         when 1 =>
            Buf (1) := Byte (Value);
         when 2 =>
            Buf (1) := Byte (16#40#) or Byte (Value / 2**8);
            Buf (2) := Byte (Value mod 2**8);
         when 4 =>
            Buf (1) := Byte (16#80#) or Byte (Value / 2**24);
            Buf (2) := Byte ((Value / 2**16) mod 2**8);
            Buf (3) := Byte ((Value / 2**8) mod 2**8);
            Buf (4) := Byte (Value mod 2**8);
         when others =>
            Buf (1) := Byte (16#C0#) or Byte (Value / 2**56);
            Buf (2) := Byte ((Value / 2**48) mod 2**8);
            Buf (3) := Byte ((Value / 2**40) mod 2**8);
            Buf (4) := Byte ((Value / 2**32) mod 2**8);
            Buf (5) := Byte ((Value / 2**24) mod 2**8);
            Buf (6) := Byte ((Value / 2**16) mod 2**8);
            Buf (7) := Byte ((Value / 2**8) mod 2**8);
            Buf (8) := Byte (Value mod 2**8);
      end case;

      Decode (Buf, 1, Width, Decoded, Consumed, Status);
      pragma Assert (Status = Ok);
      pragma Assert (Consumed = Width);
      pragma Assert (Decoded = Value);
   end Lemma_VarInt_Nonminimal_Decode;

end Sparquic.VarInt;
