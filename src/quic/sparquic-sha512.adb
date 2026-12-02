pragma SPARK_Mode (On);

with LSC.HMAC_SHA384;
with LSC.SHA512;
with LSC.Types;
with Sparquic.HW_Crypto;

package body Sparquic.SHA512 is

   use type LSC.Types.Word64;

   function Hash (Data : Byte_Array) return SHA512_Digest is
   begin
      return HW_Crypto.SHA512_Digest_Bytes (Data);
   end Hash;

   function Hash_384 (Data : Byte_Array) return SHA384_Digest is
   begin
      return HW_Crypto.SHA384_Digest_Bytes (Data);
   end Hash_384;

   function Pack_Block (Bytes : Byte_Array) return LSC.SHA512.Block_Type
   with Pre => Bytes'Length <= Block_Size
   is
      Raw : array (0 .. Block_Size - 1) of LSC.Types.Byte := [others => 0];
      Blk : LSC.SHA512.Block_Type;
   begin
      for I in 0 .. Bytes'Length - 1 loop
         pragma Loop_Invariant (True);
         Raw (I) := LSC.Types.Byte (Bytes (Bytes'First + I));
      end loop;

      for W in LSC.SHA512.Block_Index loop
         pragma Loop_Invariant (True);
         Blk (W) :=
           LSC.Types.Byte_Array64_To_Word64
             ([0 => Raw (8 * Natural (W)),
               1 => Raw (8 * Natural (W) + 1),
               2 => Raw (8 * Natural (W) + 2),
               3 => Raw (8 * Natural (W) + 3),
               4 => Raw (8 * Natural (W) + 4),
               5 => Raw (8 * Natural (W) + 5),
               6 => Raw (8 * Natural (W) + 6),
               7 => Raw (8 * Natural (W) + 7)]);
      end loop;
      return Blk;
   end Pack_Block;

   function HMAC_384 (Key : Byte_Array; Data : Byte_Array) return SHA384_Digest
   is
      Key_Blk   : LSC.SHA512.Block_Type;
      Ctx       : LSC.HMAC_SHA384.Context_Type;
      Full_Blks : constant Natural := Data'Length / Block_Size;
      Rem_Bytes : constant Natural := Data'Length mod Block_Size;
      Prf       : LSC.SHA512.SHA384_Hash_Type;
      Out_D     : SHA384_Digest := Zero_Digest_384;
      W_Bytes   : LSC.Types.Byte_Array64_Type;
   begin
      if Key'Length > Block_Size then
         Key_Blk := Pack_Block (Hash_384 (Key));
      else
         Key_Blk := Pack_Block (Key);
      end if;

      Ctx := LSC.HMAC_SHA384.Context_Init (Key_Blk);

      for B in 0 .. Full_Blks - 1 loop
         pragma Loop_Invariant (True);
         LSC.HMAC_SHA384.Context_Update
           (Ctx,
            Pack_Block
              (Data
                 (Data'First + B * Block_Size
                  .. Data'First + B * Block_Size + (Block_Size - 1))));
      end loop;

      if Rem_Bytes = 0 then
         LSC.HMAC_SHA384.Context_Finalize (Ctx, LSC.SHA512.Null_Block, 0);
      else
         LSC.HMAC_SHA384.Context_Finalize
           (Ctx,
            Pack_Block
              (Data (Data'First + Full_Blks * Block_Size .. Data'Last)),
            LSC.Types.Word64 (Rem_Bytes) * 8);
      end if;

      Prf := LSC.HMAC_SHA384.Get_Prf (Ctx);
      for I in LSC.SHA512.SHA384_Hash_Index loop
         pragma Loop_Invariant (True);
         W_Bytes := LSC.Types.Word64_To_Byte_Array64 (Prf (I));
         for J in 0 .. 7 loop
            Out_D (1 + 8 * Natural (I) + J) :=
              Byte (W_Bytes (LSC.Types.Index (J)));
         end loop;
      end loop;
      return Out_D;
   end HMAC_384;

   function HKDF_Extract_384
     (Salt : Byte_Array; IKM : Byte_Array) return SHA384_Digest
   is
      Zero_Salt : constant SHA384_Digest := Zero_Digest_384;
   begin
      if Salt'Length = 0 then
         return HMAC_384 (Zero_Salt, IKM);
      else
         return HMAC_384 (Salt, IKM);
      end if;
   end HKDF_Extract_384;

   procedure HKDF_Expand_Label_Context_384
     (Secret  : SHA384_Digest;
      Label   : String;
      Context : Byte_Array;
      Out_Buf : out Byte_Array)
   is
      Prefix         : constant String := "tls13 ";
      Full_Label_Len : constant Natural := Prefix'Length + Label'Length;
      Info_Len       : constant Natural :=
        2 + 1 + Full_Label_Len + 1 + Context'Length;
      T_In           : Byte_Array (1 .. Info_Len + 1) := [others => 0];
      Digest         : SHA384_Digest;
      Pos            : Positive;
   begin
      Out_Buf := [others => 0];
      T_In (1) := Byte (Out_Buf'Length / 256);
      T_In (2) := Byte (Out_Buf'Length mod 256);
      T_In (3) := Byte (Full_Label_Len);
      Pos := 4;

      for I in Prefix'Range loop
         pragma Loop_Invariant (Pos = 4 + (I - Prefix'First));
         T_In (Pos) := Byte (Character'Pos (Prefix (I)));
         Pos := Pos + 1;
      end loop;

      for I in Label'Range loop
         pragma Loop_Invariant (Pos = 4 + Prefix'Length + (I - Label'First));
         T_In (Pos) := Byte (Character'Pos (Label (I)));
         Pos := Pos + 1;
      end loop;

      T_In (Pos) := Byte (Context'Length);
      Pos := Pos + 1;

      for I in 0 .. Context'Length - 1 loop
         pragma Loop_Invariant (Pos = 5 + Full_Label_Len);
         T_In (Pos + I) := Context (Context'First + I);
      end loop;

      T_In (Info_Len + 1) := 1;
      Digest := HMAC_384 (Secret, T_In);

      for I in 0 .. Out_Buf'Length - 1 loop
         pragma Loop_Invariant (True);
         Out_Buf (Out_Buf'First + I) := Digest (1 + I);
      end loop;
   end HKDF_Expand_Label_Context_384;

   procedure HKDF_Expand_Label_384
     (Secret : SHA384_Digest; Label : String; Out_Buf : out Byte_Array)
   is
      Empty_Ctx : constant Byte_Array (1 .. 0) := [others => 0];
   begin
      HKDF_Expand_Label_Context_384 (Secret, Label, Empty_Ctx, Out_Buf);
   end HKDF_Expand_Label_384;

end Sparquic.SHA512;
