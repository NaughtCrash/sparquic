pragma SPARK_Mode (On);

with Sparquic.Types;     use Sparquic.Types;
with Sparquic.HW_Crypto; use Sparquic.HW_Crypto;

--  Pluggable QUIC cryptography contracts:
--  RFC 7748 X25519 (Curve25519) Elliptic-Curve Diffie-Hellman Key Exchange.
--  Note: Scalar_Mult delegates curve arithmetic to trusted HW_Crypto.X25519_Mult;
--  SPARK contracts below prove RFC 7748 §5 scalar clamping properties, clamping
--  invariance, exact all-zero shared-secret detection (RFC 7748 §6.1 / RFC 8446
--  §7.4.2), and failure zeroization, without claiming constant-time execution.
package Sparquic.X25519 is
   Key_Size : constant := 32;

   subtype X25519_Key is Byte_Array (1 .. Key_Size);

   Zero_Key   : constant X25519_Key := [others => 0];
   Base_Point : constant X25519_Key := [1 => 9, others => 0];

   --  RFC 7748 §5 scalar clamping: clear bits 0..2, clear bit 255, set bit 254.
   function Clamp_Scalar (S : X25519_Key) return X25519_Key is
     ([for I in 1 .. Key_Size =>
         (if I = 1 then S (1) and 16#F8#
          elsif I = Key_Size then (S (Key_Size) and 16#7F#) or 16#40#
          else S (I))])
   with
     Global => null,
     Post   => (Clamp_Scalar'Result (1) and 7) = 0
       and then (Clamp_Scalar'Result (Key_Size) and 16#80#) = 0
       and then (Clamp_Scalar'Result (Key_Size) and 16#40#) = 16#40#
       and then (for all I in 2 .. Key_Size - 1 => Clamp_Scalar'Result (I) = S (I))
       and then Clamp_Scalar'Result = Spec_Clamp_X25519 (S);

   --  RFC 7748 Section 5: X25519 scalar multiplication (clamps Scalar per spec).
   function Scalar_Mult
     (Scalar : X25519_Key;
      Point  : X25519_Key) return X25519_Key
   with
     Global => null,
     Post   => Scalar_Mult'Result =
       Spec_X25519_Clamped (Clamp_Scalar (Scalar), Point);

   --  Compute X25519 public key from a 32-byte private key (u = 9 basepoint).
   function Public_Key (Secret : X25519_Key) return X25519_Key is
     (Scalar_Mult (Secret, Base_Point))
   with
     Global => null,
     Post   => Public_Key'Result =
       Spec_X25519_Clamped (Clamp_Scalar (Secret), Base_Point);

   --  Bitwise-OR accumulator check for all-zero shared secret (RFC 7748 §6.1).
   function Is_All_Zero (K : X25519_Key) return Boolean with
     Global => null,
     Post   => Is_All_Zero'Result = (for all I in K'Range => K (I) = 0);

   --  RFC 7748 §6.1 / RFC 8446 §7.4.2 checked ECDH shared-secret derivation:
   --  rejects low-order peer points yielding an all-zero shared secret.
   procedure ECDH_Shared
     (Secret   : X25519_Key;
      Peer_Pub : X25519_Key;
      Shared   : out X25519_Key;
      Status   : out Status_Code)
   with
     Global  => null,
     Depends => ((Shared, Status) => (Secret, Peer_Pub)),
     Post    => (Status = Ok or else Status = Auth_Failed)
       and then ((Status = Auth_Failed) =
                   Is_All_Zero (Scalar_Mult (Secret, Peer_Pub)))
       and then (if Status = Ok then
                   Shared = Scalar_Mult (Secret, Peer_Pub)
                   and then not Is_All_Zero (Shared)
                 else
                   Shared = Zero_Key);

end Sparquic.X25519;
