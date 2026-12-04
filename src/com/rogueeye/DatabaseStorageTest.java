
package com.rogueeye;

public class DatabaseStorageTest {

    public static void main(String[] args) {

        AccessPoint ap = new AccessPoint();

        // Synthetic test observation
        ap.setSsid("Tharun's F16");
        ap.setBssid("AA:BB:CC:DD:EE:FF");
        ap.setRssi(-45);
        ap.setChannel(6);
        ap.setEncryption("WPA2");
        ap.setSource("TEST");

        String result =
            "WARNING - Potential Evil Twin. Investigate!";

        DatabaseStorage storage = new DatabaseStorage();

        try {

            storage.saveObservation(ap, result);

            System.out.println(
                "================================");

            System.out.println(
                "ROGUEEYE DATABASE TEST: PASS");

            System.out.println(
                "================================");

        } catch (Exception e) {

            System.out.println("DATABASE TEST: FAILED");
            e.printStackTrace();
        }
    }
}
