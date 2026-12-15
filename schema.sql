-- MediStock Rx: multi-tenant schema (MySQL 8 / Azure Database for MySQL)
-- Tenant tables carry drugstore_id and the API adds it to every query.
-- generic_reference is shared read-only data (the "Medicine DB Generic List" in Figure C-1).
CREATE DATABASE IF NOT EXISTS medistock_rx CHARACTER SET utf8mb4;
USE medistock_rx;

CREATE TABLE drugstores (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(120) NOT NULL,
  status ENUM('pending','verified','rejected') NOT NULL DEFAULT 'pending', -- set by the system owner after checking the FDA LTO and PRC license
  address VARCHAR(200) NOT NULL DEFAULT '',
  phone VARCHAR(20) NOT NULL DEFAULT '',
  lto_number VARCHAR(60) NOT NULL DEFAULT '',
  lto_expiry DATE NULL,
  pharmacist_name VARCHAR(100) NOT NULL DEFAULT '',
  prc_number VARCHAR(40) NOT NULL DEFAULT '',
  verified_at DATETIME NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE profiles (
  id INT AUTO_INCREMENT PRIMARY KEY,
  drugstore_id INT NOT NULL,
  name VARCHAR(100) NOT NULL,
  email VARCHAR(120) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  role ENUM('Admin','Pharmacist','Pharmacy Assistant','Inventory Staff') NOT NULL,
  consent_at DATETIME NULL, -- Data Privacy Act (RA 10173) consent given at registration
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX (drugstore_id),
  FOREIGN KEY (drugstore_id) REFERENCES drugstores(id) ON DELETE CASCADE
);

CREATE TABLE medicines (
  id INT AUTO_INCREMENT PRIMARY KEY,
  drugstore_id INT NOT NULL,
  brand_name VARCHAR(100) NOT NULL,
  generic_name VARCHAR(100) NOT NULL,
  strength VARCHAR(30) NOT NULL,
  dosage_form VARCHAR(30) NOT NULL,
  batch_no VARCHAR(40) NOT NULL,
  quantity INT NOT NULL CHECK (quantity >= 0),
  reorder_level INT NOT NULL CHECK (reorder_level >= 0),
  expiry_date DATE NOT NULL,
  price DECIMAL(10,2) NOT NULL DEFAULT 0, -- selling price (SRP) in pesos, set by the Admin
  rx TINYINT(1) NOT NULL DEFAULT 0, -- 1 = a prescription is required
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX (drugstore_id, expiry_date),
  INDEX (drugstore_id, generic_name),
  FOREIGN KEY (drugstore_id) REFERENCES drugstores(id) ON DELETE CASCADE
);

CREATE TABLE stock_logs (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  drugstore_id INT NOT NULL,
  medicine_name VARCHAR(160) NOT NULL,
  type ENUM('in','out') NOT NULL,
  quantity INT NOT NULL CHECK (quantity > 0),
  reason VARCHAR(120) NOT NULL,
  user_id INT NULL,
  user_name VARCHAR(100) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX (drugstore_id, id),
  FOREIGN KEY (drugstore_id) REFERENCES drugstores(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES profiles(id) ON DELETE SET NULL
);

CREATE TABLE write_offs (
  id INT AUTO_INCREMENT PRIMARY KEY,
  drugstore_id INT NOT NULL,
  brand_name VARCHAR(100) NOT NULL,
  generic_name VARCHAR(100) NOT NULL,
  strength VARCHAR(30) NOT NULL,
  dosage_form VARCHAR(30) NOT NULL,
  batch_no VARCHAR(40) NOT NULL,
  quantity INT NOT NULL,
  reorder_level INT NOT NULL,
  expiry_date DATE NOT NULL,
  price DECIMAL(10,2) NOT NULL DEFAULT 0,
  rx TINYINT(1) NOT NULL DEFAULT 0,
  written_off_by VARCHAR(100) NOT NULL,
  written_off_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX (drugstore_id),
  FOREIGN KEY (drugstore_id) REFERENCES drugstores(id) ON DELETE CASCADE
);

-- Starter list of common brand-to-generic matches. It may be incomplete: extend it and have a
-- licensed pharmacist review it, because substitution accuracy depends on this data (study section 3.5).
CREATE TABLE generic_reference (
  id INT AUTO_INCREMENT PRIMARY KEY,
  brand_name VARCHAR(100) NOT NULL UNIQUE,
  generic_name VARCHAR(100) NOT NULL,
  INDEX (generic_name)
);
INSERT INTO generic_reference (brand_name, generic_name) VALUES
('Biogesic','Paracetamol'),('Tempra','Paracetamol'),('Medicol','Ibuprofen'),('Dolfenal','Mefenamic acid'),
('Cozaar','Losartan'),('Glucophage','Metformin'),('Zyrtec','Cetirizine'),('Amoxil','Amoxicillin'),
('Losec','Omeprazole'),('Norvasc','Amlodipine'),('Lipitor','Atorvastatin'),('Ventolin','Salbutamol'),
('Mucosolvan','Ambroxol'),('Diatabs','Loperamide'),('Claritin','Loratadine');

-- Customer bookings (reservations for pickup). Payment is a mockup only: no real payment is processed.
CREATE TABLE IF NOT EXISTS bookings (
  id INT AUTO_INCREMENT PRIMARY KEY,
  drugstore_id INT NOT NULL,
  customer_name VARCHAR(100) NOT NULL,
  contact VARCHAR(40) NOT NULL,
  pickup_date DATE NOT NULL,
  note VARCHAR(200) NOT NULL DEFAULT '',
  payment_method ENUM('pickup','gcash','card') NOT NULL DEFAULT 'pickup',
  payment_status VARCHAR(40) NOT NULL,
  status ENUM('Pending','Approved','Ready','Completed','Cancelled') NOT NULL DEFAULT 'Pending',
  consent_at DATETIME NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX (drugstore_id, id),
  FOREIGN KEY (drugstore_id) REFERENCES drugstores(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS booking_items (
  id INT AUTO_INCREMENT PRIMARY KEY,
  booking_id INT NOT NULL,
  medicine_id INT NULL,
  medicine_name VARCHAR(160) NOT NULL,
  quantity INT NOT NULL,
  unit_price DECIMAL(10,2) NOT NULL DEFAULT 0,
  rx TINYINT(1) NOT NULL DEFAULT 0,
  INDEX (booking_id),
  FOREIGN KEY (booking_id) REFERENCES bookings(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS store_reports (
  id INT AUTO_INCREMENT PRIMARY KEY,
  drugstore_id INT NOT NULL,
  message VARCHAR(300) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX (drugstore_id),
  FOREIGN KEY (drugstore_id) REFERENCES drugstores(id) ON DELETE CASCADE
);
