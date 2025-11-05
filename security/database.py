import psycopg2
from psycopg2.extras import RealDictCursor
from psycopg2 import pool
import os


class Database:
    _connection_pool = None
    
    @staticmethod
    def initialize():
        try:
            Database._connection_pool = psycopg2.pool.SimpleConnectionPool(
                1, 10,
                host=os.getenv('DB_HOST', 'localhost'),
                port=os.getenv('DB_PORT', '5432'),
                database=os.getenv('DB_NAME', 'security_app'),
                user=os.getenv('DB_USER', 'security_user'),
                password=os.getenv('DB_PASSWORD', 'security_password')
            )
        except Exception as e:
            print(f"Erreur de connexion à la base de données: {e}")
            raise
    
    @staticmethod
    def get_connection():
        if Database._connection_pool is None:
            Database.initialize()
        return Database._connection_pool.getconn()
    
    @staticmethod
    def return_connection(conn):
        Database._connection_pool.putconn(conn)
    
    @staticmethod
    def execute_query(query, params=None, fetch_one=False, fetch_all=False):
        conn = Database.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cursor:
                cursor.execute(query, params)
                if fetch_one:
                    result = cursor.fetchone()
                    return dict(result) if result else None
                elif fetch_all:
                    return [dict(row) for row in cursor.fetchall()]
                conn.commit()
                return cursor.rowcount
        except Exception as e:
            conn.rollback()
            raise e
        finally:
            Database.return_connection(conn)

