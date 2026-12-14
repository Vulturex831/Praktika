CREATE TABLE IF NOT EXISTS demo_property_contacts (
  property_id BIGINT PRIMARY KEY REFERENCES properties(id) ON DELETE CASCADE,
  owner_name TEXT NOT NULL,
  phone VARCHAR(30) NOT NULL
);
INSERT INTO demo_property_contacts (property_id, owner_name, phone)
SELECT id, 'Тестовый собственник', '+12025550100' FROM properties
WHERE created_by IS NULL AND title IN ('Современная резиденция с панорамными окнами',
'Светлая квартира в спокойном районе',
'Дизайнерские апартаменты в центре',
'Пентхаус с видом на горы',
'Семейная квартира рядом с парком',
'Таунхаус с собственной террасой',
'Современная квартира в новом ЖК',
'Загородный дом у предгорья',
'Уютная квартира с балконом',
'Просторная квартира для семьи',
'Апартаменты в деловом центре',
'Светлый дом с садом')
ON CONFLICT (property_id) DO NOTHING;
