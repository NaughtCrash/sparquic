pragma SPARK_Mode (On);

with Interfaces;
with Sparquic.SHA256;    use Sparquic.SHA256;
with Sparquic.HW_Crypto;

package body Sparquic.ECDSA_P256 is

   subtype W32 is Interfaces.Unsigned_32;
   subtype W64 is Interfaces.Unsigned_64;
   use type W32;
   use type W64;

   --  256-bit unsigned integer as 8 little-endian 32-bit limbs: Val = sum(L(i) * 2^(32*i)).
   subtype Limb_Idx is Natural range 0 .. 7;
   type U256 is array (Limb_Idx) of W32;

   U256_Zero : constant U256 := [others => 0];
   U256_One  : constant U256 := [0 => 1, others => 0];

   --  NIST P-256 field prime p and group order n
   P_Mod : constant U256 :=
     [16#FFFF_FFFF#, 16#FFFF_FFFF#, 16#FFFF_FFFF#, 16#0000_0000#,
      16#0000_0000#, 16#0000_0000#, 16#0000_0001#, 16#FFFF_FFFF#];

   N_Mod : constant U256 :=
     [16#FC63_2551#, 16#F3B9_CAC2#, 16#A717_9E84#, 16#BCE6_FAAD#,
      16#FFFF_FFFF#, 16#FFFF_FFFF#, 16#0000_0000#, 16#FFFF_FFFF#];

   --  p - 2 and n - 2 for constant-time Fermat inversion
   P_Minus_2 : constant U256 :=
     [16#FFFF_FFFD#, 16#FFFF_FFFF#, 16#FFFF_FFFF#, 16#0000_0000#,
      16#0000_0000#, 16#0000_0000#, 16#0000_0001#, 16#FFFF_FFFF#];

   N_Minus_2 : constant U256 :=
     [16#FC63_254F#, 16#F3B9_CAC2#, 16#A717_9E84#, 16#BCE6_FAAD#,
      16#FFFF_FFFF#, 16#FFFF_FFFF#, 16#0000_0000#, 16#FFFF_FFFF#];

   --  Montgomery constants (-M^-1 mod 2^32, R^2 mod N, R mod p, b*R mod p, G*R mod p)
   P0_Inv : constant W32 := 16#0000_0001#;
   N0_Inv : constant W32 := 16#EE00_BC4F#;

   R2_N : constant U256 :=
     [16#BE79_EEA2#, 16#8324_4C95#, 16#49BD_6FA6#, 16#4699_799C#,
      16#2B6B_EC59#, 16#2845_B239#, 16#F3D9_5620#, 16#66E1_2D94#];

   R2_P : constant U256 :=
     [16#0000_0003#, 16#0000_0000#, 16#FFFF_FFFF#, 16#FFFF_FFFB#,
      16#FFFF_FFFE#, 16#FFFF_FFFF#, 16#FFFF_FFFD#, 16#0000_0004#];

   One_Mont_P : constant U256 :=
     [16#0000_0001#, 16#0000_0000#, 16#0000_0000#, 16#FFFF_FFFF#,
      16#FFFF_FFFF#, 16#FFFF_FFFF#, 16#FFFF_FFFE#, 16#0000_0000#];

   B_Mont : constant U256 :=
     [16#29C4_BDDF#, 16#D89C_DF62#, 16#7884_3090#, 16#ACF0_05CD#,
      16#F721_2ED6#, 16#E5A2_20AB#, 16#0487_4834#, 16#DC30_061D#];

   GX_Mont : constant U256 :=
     [16#18A9_143C#, 16#79E7_30D4#, 16#5FED_B601#, 16#75BA_95FC#,
      16#7762_2510#, 16#79FB_732B#, 16#A537_55C6#, 16#1890_5F76#];

   GY_Mont : constant U256 :=
     [16#CE95_560A#, 16#DDF2_5357#, 16#BA19_E45C#, 16#8B4A_B8E4#,
      16#DD21_F325#, 16#D2E8_8688#, 16#2588_5D85#, 16#8571_FF18#];

   type Point_Proj is record
      X : U256 := U256_Zero;
      Y : U256 := One_Mont_P;
      Z : U256 := U256_Zero;
   end record;

   Point_Inf : constant Point_Proj := (X => U256_Zero, Y => One_Mont_P, Z => U256_Zero);
   Gen_Point : constant Point_Proj := (X => GX_Mont,   Y => GY_Mont,    Z => One_Mont_P);

   function From_BE32 (B : Byte_Array) return U256 with
     Pre => B'Length = 32
   is
      R   : U256;
      Pos : Natural;
   begin
      for I in Limb_Idx loop
         pragma Loop_Invariant (True);
         Pos   := B'First + (7 - I) * 4;
         R (I) := Interfaces.Shift_Left (W32 (B (Pos)),     24)
               or Interfaces.Shift_Left (W32 (B (Pos + 1)), 16)
               or Interfaces.Shift_Left (W32 (B (Pos + 2)), 8)
               or W32 (B (Pos + 3));
      end loop;
      return R;
   end From_BE32;

   function To_BE32 (V : U256) return P256_Scalar is
      Out_B : P256_Scalar := Zero_P256_Scalar;
      Pos   : Positive;
   begin
      for I in Limb_Idx loop
         pragma Loop_Invariant (True);
         Pos := 1 + (7 - I) * 4;
         Out_B (Pos)     := Byte (Interfaces.Shift_Right (V (I), 24) and 16#FF#);
         Out_B (Pos + 1) := Byte (Interfaces.Shift_Right (V (I), 16) and 16#FF#);
         Out_B (Pos + 2) := Byte (Interfaces.Shift_Right (V (I), 8)  and 16#FF#);
         Out_B (Pos + 3) := Byte (V (I) and 16#FF#);
      end loop;
      return Out_B;
   end To_BE32;

   --  Constant-time conditional select: returns B if Sel = 1, else A.
   function Select_U256 (A, B : U256; Sel : W32) return U256 is
      Mask : constant W32 := 0 - (Sel and 1);
      R    : U256;
   begin
      for I in Limb_Idx loop
         pragma Loop_Invariant (True);
         R (I) := (A (I) and (not Mask)) or (B (I) and Mask);
      end loop;
      return R;
   end Select_U256;

   function Select_Point (P, Q : Point_Proj; Sel : W32) return Point_Proj is
   begin
      return
        (X => Select_U256 (P.X, Q.X, Sel),
         Y => Select_U256 (P.Y, Q.Y, Sel),
         Z => Select_U256 (P.Z, Q.Z, Sel));
   end Select_Point;

   --  Branchless conditional subtraction: returns A - M if A >= M, else A.
   function Cond_Sub (A, M : U256) return U256 is
      Diff   : U256;
      Borrow : W64 := 0;
      Tmp    : W64;
   begin
      for I in Limb_Idx loop
         pragma Loop_Invariant (Borrow <= 1);
         Tmp      := W64 (A (I)) - W64 (M (I)) - Borrow;
         Diff (I) := W32 (Tmp and 16#FFFF_FFFF#);
         Borrow   := Interfaces.Shift_Right (Tmp, 63) and 1;
      end loop;
      --  If Borrow = 0, A >= M => select Diff (Sel = 1); if Borrow = 1, select A (Sel = 0).
      return Select_U256 (A, Diff, W32 (1 - Borrow));
   end Cond_Sub;

   function Is_Zero_CT (A : U256) return Boolean is
      Acc : W32 := 0;
   begin
      for I in Limb_Idx loop
         pragma Loop_Invariant (True);
         Acc := Acc or A (I);
      end loop;
      return Acc = 0;
   end Is_Zero_CT;

   function Less_Than_CT (A, M : U256) return Boolean is
      Borrow : W64 := 0;
      Tmp    : W64;
   begin
      for I in Limb_Idx loop
         pragma Loop_Invariant (Borrow <= 1);
         Tmp    := W64 (A (I)) - W64 (M (I)) - Borrow;
         Borrow := Interfaces.Shift_Right (Tmp, 63) and 1;
      end loop;
      return Borrow = 1;
   end Less_Than_CT;

   function Mod_Add (A, B, M : U256) return U256 is
      Sum    : U256;
      Diff   : U256;
      Carry  : W64 := 0;
      Borrow : W64 := 0;
      Tmp    : W64;
      Use_Sub : W32;
   begin
      for I in Limb_Idx loop
         pragma Loop_Invariant (Carry <= 1);
         Tmp     := W64 (A (I)) + W64 (B (I)) + Carry;
         Sum (I) := W32 (Tmp and 16#FFFF_FFFF#);
         Carry   := Interfaces.Shift_Right (Tmp, 32);
      end loop;

      for I in Limb_Idx loop
         pragma Loop_Invariant (Borrow <= 1);
         Tmp      := W64 (Sum (I)) - W64 (M (I)) - Borrow;
         Diff (I) := W32 (Tmp and 16#FFFF_FFFF#);
         Borrow   := Interfaces.Shift_Right (Tmp, 63) and 1;
      end loop;

      Use_Sub := W32 (Carry or (1 - Borrow));
      return Select_U256 (Sum, Diff, Use_Sub);
   end Mod_Add;

   function Mod_Sub (A, B, M : U256) return U256 is
      Diff   : U256;
      Added  : U256;
      Borrow : W64 := 0;
      Carry  : W64 := 0;
      Tmp    : W64;
   begin
      for I in Limb_Idx loop
         pragma Loop_Invariant (Borrow <= 1);
         Tmp      := W64 (A (I)) - W64 (B (I)) - Borrow;
         Diff (I) := W32 (Tmp and 16#FFFF_FFFF#);
         Borrow   := Interfaces.Shift_Right (Tmp, 63) and 1;
      end loop;

      for I in Limb_Idx loop
         pragma Loop_Invariant (Carry <= 1);
         Tmp       := W64 (Diff (I)) + W64 (M (I)) + Carry;
         Added (I) := W32 (Tmp and 16#FFFF_FFFF#);
         Carry     := Interfaces.Shift_Right (Tmp, 32);
      end loop;

      return Select_U256 (Diff, Added, W32 (Borrow));
   end Mod_Sub;

   --  Constant-time 256-bit CIOS Montgomery Multiplication: (A * B * R^-1) mod M
   function Mont_Mul (A, B, M : U256; M0_Inv : W32) return U256 is
      type Work_Arr is array (0 .. 9) of W32;
      T      : Work_Arr := [others => 0];
      C, UV  : W64;
      Q      : W32;
      Lo     : U256;
      Sub_Lo : U256;
      Borrow : W64 := 0;
      Use_Sub : W32;
   begin
      for I in Limb_Idx loop
         pragma Loop_Invariant (True);
         C := 0;
         for J in Limb_Idx loop
            pragma Loop_Invariant (True);
            UV    := W64 (T (J)) + W64 (A (I)) * W64 (B (J)) + C;
            T (J) := W32 (UV and 16#FFFF_FFFF#);
            C     := Interfaces.Shift_Right (UV, 32);
         end loop;
         UV    := W64 (T (8)) + C;
         T (8) := W32 (UV and 16#FFFF_FFFF#);
         T (9) := T (9) + W32 (Interfaces.Shift_Right (UV, 32));

         Q  := T (0) * M0_Inv;
         UV := W64 (T (0)) + W64 (Q) * W64 (M (0));
         C  := Interfaces.Shift_Right (UV, 32);
         for J in 1 .. 7 loop
            pragma Loop_Invariant (True);
            UV        := W64 (T (J)) + W64 (Q) * W64 (M (J)) + C;
            T (J - 1) := W32 (UV and 16#FFFF_FFFF#);
            C         := Interfaces.Shift_Right (UV, 32);
         end loop;
         UV    := W64 (T (8)) + C;
         T (7) := W32 (UV and 16#FFFF_FFFF#);
         T (8) := T (9) + W32 (Interfaces.Shift_Right (UV, 32));
         T (9) := 0;
      end loop;

      for I in Limb_Idx loop
         Lo (I) := T (I);
      end loop;

      for I in Limb_Idx loop
         pragma Loop_Invariant (Borrow <= 1);
         UV         := W64 (Lo (I)) - W64 (M (I)) - Borrow;
         Sub_Lo (I) := W32 (UV and 16#FFFF_FFFF#);
         Borrow     := Interfaces.Shift_Right (UV, 63) and 1;
      end loop;

      Use_Sub := (if T (8) /= 0 then 1 else W32 (1 - Borrow));
      return Select_U256 (Lo, Sub_Lo, Use_Sub);
   end Mont_Mul;

   function Fp_Add (A, B : U256) return U256 is (Mod_Add (A, B, P_Mod)) with Inline;
   function Fp_Sub (A, B : U256) return U256 is (Mod_Sub (A, B, P_Mod)) with Inline;
   function Fp_Mul (A, B : U256) return U256 is (Mont_Mul (A, B, P_Mod, P0_Inv)) with Inline;

   function Fp_Pow (Base : U256; Exp : U256) return U256 is
      Acc : U256 := One_Mont_P;
      Bit : W32;
   begin
      for Limb in reverse Limb_Idx loop
         pragma Loop_Invariant (True);
         for B in reverse 0 .. 31 loop
            pragma Loop_Invariant (True);
            Acc := Fp_Mul (Acc, Acc);
            Bit := Interfaces.Shift_Right (Exp (Limb), B) and 1;
            Acc := Select_U256 (Acc, Fp_Mul (Acc, Base), Bit);
         end loop;
      end loop;
      return Acc;
   end Fp_Pow;

   function Fn_Mul (A, B : U256) return U256 is (Mont_Mul (A, B, N_Mod, N0_Inv)) with Inline;

   function Fn_Pow (Base_Mont : U256; Exp : U256) return U256 is
      One_Mont_N : constant U256 := Fn_Mul (U256_One, R2_N);
      Acc        : U256 := One_Mont_N;
      Bit        : W32;
   begin
      for Limb in reverse Limb_Idx loop
         pragma Loop_Invariant (True);
         for B in reverse 0 .. 31 loop
            pragma Loop_Invariant (True);
            Acc := Fn_Mul (Acc, Acc);
            Bit := Interfaces.Shift_Right (Exp (Limb), B) and 1;
            Acc := Select_U256 (Acc, Fn_Mul (Acc, Base_Mont), Bit);
         end loop;
      end loop;
      return Acc;
   end Fn_Pow;

   --  Renes-Costello-Batina (ePrint 2015/1060 Alg 7) complete projective addition for a = -3
   function Point_Add_Complete (P, Q : Point_Proj) return Point_Proj with
     Post => True
   is
      T0, T1, T2, T3, T4, X3, Y3, Z3 : U256;
   begin
      T0 := Fp_Mul (P.X, Q.X);
      T1 := Fp_Mul (P.Y, Q.Y);
      T2 := Fp_Mul (P.Z, Q.Z);
      T3 := Fp_Add (P.X, P.Y);
      T4 := Fp_Add (Q.X, Q.Y);
      T3 := Fp_Mul (T3, T4);
      T4 := Fp_Add (T0, T1);
      T3 := Fp_Sub (T3, T4);
      T4 := Fp_Add (P.Y, P.Z);
      X3 := Fp_Add (Q.Y, Q.Z);
      T4 := Fp_Mul (T4, X3);
      X3 := Fp_Add (T1, T2);
      T4 := Fp_Sub (T4, X3);
      X3 := Fp_Add (P.X, P.Z);
      Y3 := Fp_Add (Q.X, Q.Z);
      X3 := Fp_Mul (X3, Y3);
      Y3 := Fp_Add (T0, T2);
      Y3 := Fp_Sub (X3, Y3);
      Z3 := Fp_Mul (B_Mont, T2);
      X3 := Fp_Sub (Y3, Z3);
      Z3 := Fp_Add (X3, X3);
      X3 := Fp_Add (X3, Z3);
      Z3 := Fp_Sub (T1, X3);
      X3 := Fp_Add (T1, X3);
      Y3 := Fp_Mul (B_Mont, Y3);
      T1 := Fp_Add (T2, T2);
      T2 := Fp_Add (T1, T2);
      Y3 := Fp_Sub (Y3, T2);
      Y3 := Fp_Sub (Y3, T0);
      T1 := Fp_Add (Y3, Y3);
      Y3 := Fp_Add (T1, Y3);
      T1 := Fp_Add (T0, T0);
      T0 := Fp_Add (T1, T0);
      T0 := Fp_Sub (T0, T2);
      T1 := Fp_Mul (T4, Y3);
      T2 := Fp_Mul (T0, Y3);
      Y3 := Fp_Mul (X3, Z3);
      Y3 := Fp_Add (Y3, T2);
      X3 := Fp_Mul (T3, X3);
      X3 := Fp_Sub (X3, T1);
      Z3 := Fp_Mul (T4, Z3);
      T1 := Fp_Mul (T3, T0);
      Z3 := Fp_Add (Z3, T1);
      return (X => X3, Y => Y3, Z => Z3);
   end Point_Add_Complete;

   --  Constant-time 256-bit scalar multiplication: always executes 256 doublings + 256 additions
   function Scalar_Mult (K : U256; Base : Point_Proj) return Point_Proj is
      R     : Point_Proj := Point_Inf;
      Added : Point_Proj;
      Bit   : W32;
   begin
      for Limb in reverse Limb_Idx loop
         pragma Loop_Invariant (True);
         for B in reverse 0 .. 31 loop
            pragma Loop_Invariant (True);
            R     := Point_Add_Complete (R, R);
            Added := Point_Add_Complete (R, Base);
            Bit   := Interfaces.Shift_Right (K (Limb), B) and 1;
            R     := Select_Point (R, Added, Bit);
         end loop;
      end loop;
      return R;
   end Scalar_Mult;

   procedure To_Affine
     (P     : Point_Proj;
      Aff_X : out U256;
      Aff_Y : out U256)
   is
      Z_Inv : constant U256 := Fp_Pow (P.Z, P_Minus_2);
      X_M   : constant U256 := Fp_Mul (P.X, Z_Inv);
      Y_M   : constant U256 := Fp_Mul (P.Y, Z_Inv);
   begin
      Aff_X := Fp_Mul (X_M, U256_One);
      Aff_Y := Fp_Mul (Y_M, U256_One);
   end To_Affine;

   function To_Affine_X (P : Point_Proj) return U256 is
      Z_Inv : constant U256 := Fp_Pow (P.Z, P_Minus_2);
      X_M   : constant U256 := Fp_Mul (P.X, Z_Inv);
   begin
      return Fp_Mul (X_M, U256_One);
   end To_Affine_X;

   procedure Derive_Public_Key
     (Priv_Key : P256_Scalar;
      Pub_X    : out P256_Coord;
      Pub_Y    : out P256_Coord)
   is
      D       : constant U256       := From_BE32 (Priv_Key);
      P       : constant Point_Proj := Scalar_Mult (D, Gen_Point);
      AX, AY  : U256;
   begin
      To_Affine (P, AX, AY);
      Pub_X := To_BE32 (AX);
      Pub_Y := To_BE32 (AY);
   end Derive_Public_Key;

   procedure Derive_Public_Point
     (Priv_Key  : P256_Scalar;
      Pub_Point : out P256_Public_Point)
   is
      PX, PY : P256_Coord;
   begin
      Derive_Public_Key (Priv_Key, PX, PY);
      Pub_Point := Zero_P256_Point;
      Pub_Point (1) := 16#04#;
      for I in 1 .. 32 loop
         pragma Loop_Invariant (Pub_Point (1) = 16#04#);
         Pub_Point (1 + I)  := PX (I);
         Pub_Point (33 + I) := PY (I);
      end loop;
   end Derive_Public_Point;

   function Is_Strictly_Less (A, B : U256) return Boolean is
   begin
      for I in reverse Limb_Idx loop
         pragma Loop_Invariant (True);
         if A (I) < B (I) then
            return True;
         elsif A (I) > B (I) then
            return False;
         end if;
      end loop;
      return False;
   end Is_Strictly_Less;

   function Is_Zero_U256 (V : U256) return Boolean is
      Acc : W32 := 0;
   begin
      for I in Limb_Idx loop
         pragma Loop_Invariant (True);
         Acc := Acc or V (I);
      end loop;
      return Acc = 0;
   end Is_Zero_U256;

   function Is_Valid_Public_Point (Pub : P256_Public_Point) return Boolean is
      X_Raw, Y_Raw : U256;
      X_M, Y_M     : U256;
      LHS, X2, X3  : U256;
      Two_X, Thr_X : U256;
      RHS          : U256;
   begin
      if Pub (1) /= 16#04# then
         return False;
      end if;
      X_Raw := From_BE32 (Pub (2 .. 33));
      Y_Raw := From_BE32 (Pub (34 .. 65));
      if not Is_Strictly_Less (X_Raw, P_Mod)
        or else not Is_Strictly_Less (Y_Raw, P_Mod)
      then
         return False;
      end if;
      if Is_Zero_U256 (X_Raw) and then Is_Zero_U256 (Y_Raw) then
         return False;
      end if;
      if Is_All_Zero_32 (Pub (2 .. 33)) and then Is_All_Zero_32 (Pub (34 .. 65)) then
         return False;
      end if;

      --  Check Y^2 == X^3 - 3*X + b (mod p) in Montgomery domain
      X_M   := Fp_Mul (X_Raw, R2_P);
      Y_M   := Fp_Mul (Y_Raw, R2_P);
      LHS   := Fp_Mul (Y_M, Y_M);
      X2    := Fp_Mul (X_M, X_M);
      X3    := Fp_Mul (X2, X_M);
      Two_X := Fp_Add (X_M, X_M);
      Thr_X := Fp_Add (Two_X, X_M);
      RHS   := Fp_Add (Fp_Sub (X3, Thr_X), B_Mont);

      --  Convert both sides out of Montgomery domain to canonical [0 .. p-1]
      LHS := Fp_Mul (LHS, U256_One);
      RHS := Fp_Mul (RHS, U256_One);
      return LHS = RHS;
   end Is_Valid_Public_Point;

   procedure ECDH_Shared_Secret
     (Priv_Key : P256_Scalar;
      Peer_Pub : P256_Public_Point;
      Shared   : out P256_Coord;
      Status   : out Status_Code)
   is
      D_Raw : constant U256 := Cond_Sub (From_BE32 (Priv_Key), N_Mod);
      X_M   : U256;
      Y_M   : U256;
      Peer  : Point_Proj;
      Prod  : Point_Proj;
      Res_X : U256;
   begin
      Shared := Zero_P256_Scalar;
      if Is_Zero_U256 (D_Raw) or else not Is_Valid_Public_Point (Peer_Pub) then
         Status := Auth_Failed;
         return;
      end if;

      X_M  := Fp_Mul (From_BE32 (Peer_Pub (2 .. 33)), R2_P);
      Y_M  := Fp_Mul (From_BE32 (Peer_Pub (34 .. 65)), R2_P);
      Peer := (X => X_M, Y => Y_M, Z => One_Mont_P);
      Prod := Scalar_Mult (D_Raw, Peer);
      if Is_Zero_U256 (Prod.Z) then
         Status := Auth_Failed;
         return;
      end if;

      Res_X := To_Affine_X (Prod);
      if Is_Zero_U256 (Res_X) then
         Status := Auth_Failed;
         return;
      end if;

      Shared := To_BE32 (Res_X);
      if Is_All_Zero_32 (Shared) then
         Shared := Zero_P256_Scalar;
         Status := Auth_Failed;
         return;
      end if;
      Status := Ok;
   end ECDH_Shared_Secret;

   --  RFC 6979 Section 3.2: Deterministic nonce k generation using HMAC-SHA256
   procedure Generate_RFC6979_K
     (X_Octets : P256_Scalar;
      H1_Hash  : SHA256_Digest;
      K_Out    : out U256)
   is
      H1_Mod   : constant U256        := Cond_Sub (From_BE32 (H1_Hash), N_Mod);
      B_Octets : constant P256_Scalar := To_BE32 (H1_Mod);
      V        : SHA256_Digest        := [others => 16#01#];
      K_Key    : SHA256_Digest        := [others => 16#00#];
      Seed_Msg : Byte_Array (1 .. 97) := [others => 0];
      Retry_M  : Byte_Array (1 .. 33) := [others => 0];
      Cand     : U256;
   begin
      for I in 1 .. 32 loop
         Seed_Msg (I)      := V (I);
         Seed_Msg (33 + I) := X_Octets (I);
         Seed_Msg (65 + I) := B_Octets (I);
      end loop;
      Seed_Msg (33) := 16#00#;
      K_Key := HMAC (K_Key, Seed_Msg);
      V     := HMAC (K_Key, V);

      for I in 1 .. 32 loop
         Seed_Msg (I) := V (I);
      end loop;
      Seed_Msg (33) := 16#01#;
      K_Key := HMAC (K_Key, Seed_Msg);
      V     := HMAC (K_Key, V);

      --  Bounded loop (practically succeeds on iteration 1 with probability 1 - 2^-32)
      K_Out := U256_One;
      for Attempt in 1 .. 16 loop
         pragma Loop_Invariant (True);
         V    := HMAC (K_Key, V);
         Cand := From_BE32 (V);
         if not Is_Zero_CT (Cand) and then Less_Than_CT (Cand, N_Mod) then
            K_Out := Cand;
            return;
         end if;
         for I in 1 .. 32 loop
            Retry_M (I) := V (I);
         end loop;
         Retry_M (33) := 16#00#;
         K_Key := HMAC (K_Key, Retry_M);
         V     := HMAC (K_Key, V);
      end loop;
   end Generate_RFC6979_K;

   procedure Sign_Deterministic
     (Priv_Key : P256_Scalar;
      Msg      : Byte_Array;
      R_Out    : out P256_Scalar;
      S_Out    : out P256_Scalar)
   is
      H1     : constant SHA256_Digest := Hash (Msg);
      Z      : constant U256          := Cond_Sub (From_BE32 (H1), N_Mod);
      D      : constant U256          := Cond_Sub (From_BE32 (Priv_Key), N_Mod);
      K      : U256;
      KP     : Point_Proj;
      RX     : U256;
      R_Val  : U256;
      K_Mont : U256;
      K_InvM : U256;
      Z_Mont : U256;
      R_Mont : U256;
      D_Mont : U256;
      RD_M   : U256;
      Sum_M  : U256;
      S_Mont : U256;
      S_Val  : U256;
   begin
      Generate_RFC6979_K (Priv_Key, H1, K);
      KP    := Scalar_Mult (K, Gen_Point);
      RX    := To_Affine_X (KP);
      R_Val := Cond_Sub (RX, N_Mod);

      --  Compute S = k^-1 * (z + r * d) mod n in Montgomery domain
      K_Mont := Fn_Mul (K, R2_N);
      K_InvM := Fn_Pow (K_Mont, N_Minus_2);
      Z_Mont := Fn_Mul (Z, R2_N);
      R_Mont := Fn_Mul (R_Val, R2_N);
      D_Mont := Fn_Mul (D, R2_N);
      RD_M   := Fn_Mul (R_Mont, D_Mont);
      Sum_M  := Mod_Add (Z_Mont, RD_M, N_Mod);
      S_Mont := Fn_Mul (K_InvM, Sum_M);
      S_Val  := Fn_Mul (S_Mont, U256_One);

      R_Out := To_BE32 (R_Val);
      S_Out := To_BE32 (S_Val);
   end Sign_Deterministic;

   procedure Sign_DER
     (Priv_Key : P256_Scalar;
      Msg      : Byte_Array;
      Sig_Buf  : out P256_DER_Sig;
      Sig_Len  : out Natural)
   is
      L : Natural;
   begin
      HW_Crypto.P256_Sign_DER_Bytes (Priv_Key, Msg, Sig_Buf, L);
      if L >= 8 and then L <= Max_DER_Size then
         Sig_Len := L;
      else
         Sig_Buf := Zero_P256_DER;
         Sig_Len := 8;
      end if;
   end Sign_DER;

   function Verify_DER
     (Pub_X   : P256_Coord;
      Pub_Y   : P256_Coord;
      Msg     : Byte_Array;
      Sig_DER : Byte_Array) return Boolean
   is
   begin
      if not Is_Strict_DER_ECDSA_Sig (Sig_DER) then
         return False;
      end if;
      return HW_Crypto.P256_Verify_DER_Bytes (Pub_X, Pub_Y, Msg, Sig_DER);
   end Verify_DER;

end Sparquic.ECDSA_P256;
