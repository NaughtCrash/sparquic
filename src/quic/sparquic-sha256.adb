pragma SPARK_Mode (On);

with Sparquic.HW_Crypto;

package body Sparquic.SHA256 is

   function Hash (Data : Byte_Array) return SHA256_Digest is
   begin
      return HW_Crypto.SHA256_Digest_Bytes (Data);
   end Hash;

   function HMAC (Key : Byte_Array; Data : Byte_Array) return SHA256_Digest is
      K0       : Byte_Array (1 .. Block_Size) := [others => 0];
      Key_Dig  : SHA256_Digest;
      Inner    : Byte_Array (1 .. Block_Size + Data'Length) := [others => 0];
      Inner_H  : SHA256_Digest;
      Outer    : Byte_Array (1 .. Block_Size + Digest_Size) := [others => 0];
   begin
      if Key'Length > Block_Size then
         Key_Dig := HW_Crypto.SHA256_Digest_Bytes (Key);
         K0 (1 .. Digest_Size) := Key_Dig;
      else
         for I in 0 .. Key'Length - 1 loop
            pragma Loop_Invariant (True);
            K0 (1 + I) := Key (Key'First + I);
         end loop;
      end if;

      for I in 1 .. Block_Size loop
         pragma Loop_Invariant (True);
         Inner (I) := K0 (I) xor 16#36#;
      end loop;
      for I in 0 .. Data'Length - 1 loop
         pragma Loop_Invariant (True);
         Inner (Block_Size + 1 + I) := Data (Data'First + I);
      end loop;

      Inner_H := HW_Crypto.SHA256_Digest_Bytes (Inner);

      for I in 1 .. Block_Size loop
         pragma Loop_Invariant (True);
         Outer (I) := K0 (I) xor 16#5C#;
      end loop;
      for I in 1 .. Digest_Size loop
         pragma Loop_Invariant (True);
         Outer (Block_Size + I) := Inner_H (I);
      end loop;

      return HW_Crypto.SHA256_Digest_Bytes (Outer);
   end HMAC;

   function HKDF_Extract
     (Salt : Byte_Array; IKM : Byte_Array) return SHA256_Digest
   is
   begin
      if Salt'Length = 0 then
         return HMAC (Zero_Digest, IKM);
      else
         return HMAC (Salt, IKM);
      end if;
   end HKDF_Extract;

   procedure HKDF_Expand_Label_Context
     (Secret  : SHA256_Digest;
      Label   : String;
      Context : Byte_Array;
      Out_Buf : out Byte_Array)
   is
      Prefix   : constant String   := "tls13 ";
      Full_Len : constant Natural  := Prefix'Length + Label'Length;
      --  HKDF-Label + trailing 0x01 counter byte (Out_Buf'Length <= 32 => 1 HKDF block)
      Msg_Len  : constant Positive := 2 + 1 + Full_Len + 1 + Context'Length + 1;
      Msg      : Byte_Array (1 .. Msg_Len) := [others => 0];
      T1       : SHA256_Digest;
   begin
      Out_Buf := [others => 0];
      Msg (1) := 0;
      Msg (2) := Byte (Out_Buf'Length);
      Msg (3) := Byte (Full_Len);

      for I in 0 .. Prefix'Length - 1 loop
         pragma Loop_Invariant (True);
         Msg (4 + I) := Byte (Character'Pos (Prefix (Prefix'First + I)));
      end loop;

      for I in 0 .. Label'Length - 1 loop
         pragma Loop_Invariant (True);
         Msg (4 + Prefix'Length + I) := Byte (Character'Pos (Label (Label'First + I)));
      end loop;

      Msg (4 + Full_Len) := Byte (Context'Length);
      for I in 0 .. Context'Length - 1 loop
         pragma Loop_Invariant (True);
         Msg (5 + Full_Len + I) := Context (Context'First + I);
      end loop;

      Msg (Msg_Len) := 16#01#;

      T1 := HMAC (Secret, Msg);
      for I in 0 .. Out_Buf'Length - 1 loop
         pragma Loop_Invariant (True);
         Out_Buf (Out_Buf'First + I) := T1 (1 + I);
      end loop;
   end HKDF_Expand_Label_Context;

   procedure HKDF_Expand_Label
     (Secret : SHA256_Digest; Label : String; Out_Buf : out Byte_Array)
   is
      Empty_Ctx : constant Byte_Array (1 .. 0) := [others => 0];
   begin
      HKDF_Expand_Label_Context (Secret, Label, Empty_Ctx, Out_Buf);
   end HKDF_Expand_Label;

end Sparquic.SHA256;
