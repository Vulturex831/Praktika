CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TABLE IF NOT EXISTS users (
  id BIGSERIAL PRIMARY KEY,
  first_name VARCHAR(100) NOT NULL,
  last_name VARCHAR(100) NOT NULL,
  email VARCHAR(255) NOT NULL UNIQUE,
  phone VARCHAR(30) NOT NULL,
  password_hash TEXT NOT NULL,
  role VARCHAR(20) NOT NULL DEFAULT 'USER' CHECK (role IN ('USER', 'ADMIN')),
  status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'BLOCKED')),
  reset_token_hash TEXT,
  reset_token_expires TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS properties (
  id BIGSERIAL PRIMARY KEY,
  title VARCHAR(255) NOT NULL,
  description TEXT NOT NULL,
  price NUMERIC(14, 2) NOT NULL CHECK (price >= 0),
  address VARCHAR(255) NOT NULL,
  city VARCHAR(100) NOT NULL DEFAULT 'Алматы',
  property_type VARCHAR(50) NOT NULL DEFAULT 'Квартира',
  deal_type VARCHAR(20) NOT NULL DEFAULT 'buy' CHECK (deal_type IN ('buy', 'rent', 'daily')),
  rooms INTEGER NOT NULL DEFAULT 1 CHECK (rooms >= 0),
  area NUMERIC(8, 2) NOT NULL CHECK (area > 0),
  images JSONB NOT NULL DEFAULT '[]'::jsonb,
  status VARCHAR(20) NOT NULL DEFAULT 'PUBLISHED' CHECK (status IN ('PUBLISHED', 'DRAFT', 'RESERVED', 'SOLD', 'ARCHIVED')),
  created_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS favorites (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  property_id BIGINT NOT NULL REFERENCES properties(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (user_id, property_id)
);

CREATE TABLE IF NOT EXISTS applications (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
  property_id BIGINT REFERENCES properties(id) ON DELETE SET NULL,
  name VARCHAR(150) NOT NULL,
  phone VARCHAR(30) NOT NULL,
  email VARCHAR(255),
  preferred_time VARCHAR(50),
  message TEXT,
  status VARCHAR(20) NOT NULL DEFAULT 'NEW' CHECK (status IN ('NEW', 'IN_REVIEW', 'APPROVED', 'REJECTED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_properties_deal_status ON properties(deal_type, status);
CREATE INDEX IF NOT EXISTS idx_favorites_user ON favorites(user_id);
CREATE INDEX IF NOT EXISTS idx_applications_user ON applications(user_id);

DROP TRIGGER IF EXISTS trg_users_upd ON users;
CREATE TRIGGER trg_users_upd BEFORE UPDATE ON users FOR EACH ROW EXECUTE FUNCTION set_updated_at();

DROP TRIGGER IF EXISTS trg_props_upd ON properties;
CREATE TRIGGER trg_props_upd BEFORE UPDATE ON properties FOR EACH ROW EXECUTE FUNCTION set_updated_at();

DROP TRIGGER IF EXISTS trg_apps_upd ON applications;
CREATE TRIGGER trg_apps_upd BEFORE UPDATE ON applications FOR EACH ROW EXECUTE FUNCTION set_updated_at();

INSERT INTO properties (title, description, price, address, city, property_type, deal_type, rooms, area, images, status)
SELECT * FROM (VALUES
  ('Современная резиденция с панорамными окнами', 'Светлая резиденция с продуманной планировкой, просторной гостиной и панорамным остеклением.', 68500000::numeric, 'Бостандыкский район, пр. Аль-Фараби', 'Алматы', 'Квартира', 'buy', 3, 124.00::numeric, '["https://images.unsplash.com/photo-1600607687939-ce8a6c25118c?auto=format&fit=crop&w=1400&q=85"]'::jsonb, 'PUBLISHED'),
  ('Светлая квартира в спокойном районе', 'Уютная квартира с качественным ремонтом, мебелью и видом на предгорье.', 420000::numeric, 'Медеуский район, ул. Достык', 'Алматы', 'Квартира', 'rent', 2, 61.00::numeric, '["https://images.unsplash.com/photo-1600566753086-00f18fb6b3ea?auto=format&fit=crop&w=900&q=80"]'::jsonb, 'PUBLISHED'),
  ('Дизайнерские апартаменты в центре', 'Апартаменты в историческом центре города с дизайнерской отделкой.', 35000::numeric, 'Алмалинский район, ул. Кабанбай батыра', 'Алматы', 'Апартаменты', 'daily', 1, 42.00::numeric, '["https://images.unsplash.com/photo-1600607687920-4e2a09cf159d?auto=format&fit=crop&w=900&q=80"]'::jsonb, 'PUBLISHED')
) AS v(title, description, price, address, city, property_type, deal_type, rooms, area, images, status)
WHERE NOT EXISTS (SELECT 1 FROM properties);
