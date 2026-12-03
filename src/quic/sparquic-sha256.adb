pragma SPARK_Mode (On);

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
            pragma Loop_Invariant
              ((for all J in 0 .. I - 1 => K0 (1 + J) = Key (Key'First + J))
               and then (for all J in Key'Length + 1 .. Block_Size => K0 (J) = 0));
            K0 (1 + I) := Key (Key'First + I);
         end loop;
      end if;
      pragma Assert (K0 = Spec_HMAC_Key_Block (Key));

      for I in 1 .. Block_Size loop
         pragma Loop_Invariant
           (for all J in 1 .. I - 1 => Inner (J) = (K0 (J) xor 16#36#));
         Inner (I) := K0 (I) xor 16#36#;
      end loop;
      for I in 0 .. Data'Length - 1 loop
         pragma Loop_Invariant
           ((for all J in 1 .. Block_Size => Inner (J) = (K0 (J) xor 16#36#))
            and then (for all J in 0 .. I - 1 =>
                        Inner (Block_Size + 1 + J) = Data (Data'First + J)));
         Inner (Block_Size + 1 + I) := Data (Data'First + I);
      end loop;
      pragma Assert
        (for all I in Inner'Range =>
           Inner (I) = Spec_HMAC_Inner (Spec_HMAC_Key_Block (Key), Data) (I));
      Lemma_Spec_SHA256_Ext
        (Normalize_Slice (Inner),
         Spec_HMAC_Inner (Spec_HMAC_Key_Block (Key), Data));

      Inner_H := HW_Crypto.SHA256_Digest_Bytes (Inner);

      for I in 1 .. Block_Size loop
         pragma Loop_Invariant
           (for all J in 1 .. I - 1 => Outer (J) = (K0 (J) xor 16#5C#));
         Outer (I) := K0 (I) xor 16#5C#;
      end loop;
      for I in 1 .. Digest_Size loop
         pragma Loop_Invariant
           ((for all J in 1 .. Block_Size => Outer (J) = (K0 (J) xor 16#5C#))
            and then (for all J in 1 .. I - 1 => Outer (Block_Size + J) = Inner_H (J)));
         Outer (Block_Size + I) := Inner_H (I);
      end loop;
      declare
         Spec_IH  : constant SHA256_Digest :=
           Spec_SHA256 (Spec_HMAC_Inner (Spec_HMAC_Key_Block (Key), Data)) with Ghost;
         Spec_Out : constant Byte_Array :=
           Spec_HMAC_Outer (Spec_HMAC_Key_Block (Key), Spec_IH) with Ghost;
      begin
         pragma Assert (Inner_H = Spec_IH);
         pragma Assert
           (for all J in 1 .. Block_Size => Outer (J) = Spec_Out (J));
         pragma Assert
           (for all J in 1 .. Digest_Size =>
              Outer (Block_Size + J) = Spec_Out (Block_Size + J));
         pragma Assert
           (for all I in Outer'Range =>
              Outer (I) =
                (if I <= Block_Size then Spec_Out (I)
                 else Outer (Block_Size + (I - Block_Size))));
         pragma Assert
           (for all I in Outer'Range => Outer (I) = Spec_Out (I));
         Lemma_Spec_SHA256_Ext (Normalize_Slice (Outer), Spec_Out);
      end;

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

   function Build_TLS13_HKDF_Info
     (Out_Len : HKDF_Out_Len;
      Label   : String;
      Context : Byte_Array) return Byte_Array
   is
      Full_Label_Len : constant Natural := TLS13_Prefix'Length + Label'Length;
      Info_Len       : constant Natural :=
        2 + 1 + Full_Label_Len + 1 + Context'Length;
      T_In           : Byte_Array (1 .. Info_Len + 1) := [others => 0];
      Pos            : Positive;
   begin
      T_In (1) := 0;
      T_In (2) := Byte (Out_Len);
      T_In (3) := Byte (Full_Label_Len);
      Pos := 4;

      for I in 0 .. TLS13_Prefix'Length - 1 loop
         pragma Loop_Invariant
           (Pos = 4 + I
            and then T_In (1) = 0
            and then T_In (2) = Byte (Out_Len)
            and then T_In (3) = Byte (Full_Label_Len)
            and then (for all J in 0 .. I - 1 =>
                        T_In (4 + J) = Byte (Character'Pos (TLS13_Prefix (1 + J)))));
         T_In (Pos) := Byte (Character'Pos (TLS13_Prefix (1 + I)));
         Pos := Pos + 1;
      end loop;

      for I in 0 .. Label'Length - 1 loop
         pragma Loop_Invariant
           (Pos = 4 + TLS13_Prefix'Length + I
            and then T_In (1) = 0
            and then T_In (2) = Byte (Out_Len)
            and then T_In (3) = Byte (Full_Label_Len)
            and then (for all J in 0 .. TLS13_Prefix'Length - 1 =>
                        T_In (4 + J) = Byte (Character'Pos (TLS13_Prefix (1 + J))))
            and then (for all J in 0 .. I - 1 =>
                        T_In (4 + TLS13_Prefix'Length + J) =
                          Byte (Character'Pos (Label (Label'First + J)))));
         T_In (Pos) := Byte (Character'Pos (Label (Label'First + I)));
         Pos := Pos + 1;
      end loop;

      T_In (Pos) := Byte (Context'Length);
      Pos := Pos + 1;

      for I in 0 .. Context'Length - 1 loop
         pragma Loop_Invariant
           (Pos = 5 + Full_Label_Len
            and then T_In (1) = 0
            and then T_In (2) = Byte (Out_Len)
            and then T_In (3) = Byte (Full_Label_Len)
            and then (for all J in 0 .. TLS13_Prefix'Length - 1 =>
                        T_In (4 + J) = Byte (Character'Pos (TLS13_Prefix (1 + J))))
            and then (for all J in 0 .. Label'Length - 1 =>
                        T_In (4 + TLS13_Prefix'Length + J) =
                          Byte (Character'Pos (Label (Label'First + J))))
            and then T_In (4 + Full_Label_Len) = Byte (Context'Length)
            and then (for all J in 0 .. I - 1 =>
                        T_In (Pos + J) = Context (Context'First + J)));
         T_In (Pos + I) := Context (Context'First + I);
      end loop;

      T_In (Info_Len + 1) := 16#01#;
      return T_In;
   end Build_TLS13_HKDF_Info;

   procedure HKDF_Expand_Label_Context
     (Secret  : SHA256_Digest;
      Label   : String;
      Context : Byte_Array;
      Out_Buf : out Byte_Array)
   is
      T1 : constant SHA256_Digest :=
        HMAC (Secret, Build_TLS13_HKDF_Info (Out_Buf'Length, Label, Context));
   begin
      Out_Buf := [others => 0];
      for I in 0 .. Out_Buf'Length - 1 loop
         pragma Loop_Invariant
           (for all J in 0 .. I - 1 => Out_Buf (Out_Buf'First + J) = T1 (1 + J));
         Out_Buf (Out_Buf'First + I) := T1 (1 + I);
      end loop;
   end HKDF_Expand_Label_Context;

   procedure HKDF_Expand_Label
     (Secret : SHA256_Digest; Label : String; Out_Buf : out Byte_Array)
   is
   begin
      HKDF_Expand_Label_Context (Secret, Label, Empty_HKDF_Context, Out_Buf);
   end HKDF_Expand_Label;

end Sparquic.SHA256;
