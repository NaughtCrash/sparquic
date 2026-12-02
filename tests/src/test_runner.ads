package Test_Runner is
   procedure Check (Name : String; Condition : Boolean);
   procedure Print_Summary;
   function All_Passed return Boolean;
end Test_Runner;
