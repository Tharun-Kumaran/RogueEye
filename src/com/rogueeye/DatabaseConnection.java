
package com.rogueeye;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

public class DatabaseConnection {

    private static final String URL = envOrDefault(
            "ROGUEEYE_DB_URL",
            "jdbc:mysql://localhost:3306/rogueeye?allowPublicKeyRetrieval=true&useSSL=false");

    private static final String USER = envOrDefault("ROGUEEYE_DB_USER", "root");

    private static final String PASSWORD = envOrDefault("ROGUEEYE_DB_PASSWORD", "rogueeye");

    private static String envOrDefault(String key, String fallback) {
        String val = System.getenv(key);
        return (val == null || val.isBlank()) ? fallback : val.trim();
    }

    public static Connection getConnection() throws SQLException {

        return DriverManager.getConnection(
            URL,
            USER,
            PASSWORD
        );
    }

    public static void main(String[] args) {

        try (Connection connection = getConnection()) {

            System.out.println("RogueEye MySQL Connection Successful!");
            System.out.println("Database: " +
                connection.getCatalog());

        } catch (SQLException e) {

            System.out.println("MySQL Connection Failed!");
            e.printStackTrace();
        }
    }
}
