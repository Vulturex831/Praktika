ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check;
UPDATE users u SET role=CASE WHEN EXISTS (SELECT FROM properties WHERE created_by=u.id)
 OR EXISTS (SELECT FROM property_requests WHERE user_id=u.id) THEN 'SELLER' ELSE 'BUYER' END WHERE role='USER';
ALTER TABLE users ALTER COLUMN role SET DEFAULT 'BUYER';
ALTER TABLE users ADD CONSTRAINT users_role_check CHECK(role IN ('BUYER','SELLER','ADMIN'));
CREATE TABLE contact_messages (
 id BIGSERIAL PRIMARY KEY, name VARCHAR(150) NOT NULL, email VARCHAR(255) NOT NULL,
 message TEXT NOT NULL, processed BOOLEAN NOT NULL DEFAULT false, created_at TIMESTAMPTZ DEFAULT now()
);
WITH photos AS (
 SELECT url,n FROM unnest(ARRAY[
 '/assets/demo/photo-1600047509782-20d39509f26d.jpg',
 '/assets/demo/photo-1600047509807-ba8f99d2cdde.jpg',
 '/assets/demo/photo-1600210492486-724fe5c67fb0.jpg',
 '/assets/demo/photo-1600566753086-00f18fb6b3ea.jpg',
 '/assets/demo/photo-1600566753190-17f0baa2a6c3.jpg',
 '/assets/demo/photo-1600585154340-be6161a56a0c.jpg',
 '/assets/demo/photo-1600607687920-4e2a09cf159d.jpg',
 '/assets/demo/photo-1600607687939-ce8a6c25118c.jpg'
 ]) WITH ORDINALITY AS x(url,n)
)
UPDATE properties p SET images=to_jsonb(ARRAY(
 SELECT url FROM photos ORDER BY (url=cover.url) DESC, (n+p.id)%8 LIMIT 4
))
FROM photos cover WHERE p.created_by IS NULL AND p.id IN (SELECT property_id FROM demo_property_contacts)
AND jsonb_array_length(p.images)=1 AND split_part(p.images->>0,'?',1) =
replace(replace(cover.url,'/assets/demo/','https://images.unsplash.com/'),'.jpg','');
UPDATE properties SET status=CASE title WHEN 'Таунхаус с собственной террасой' THEN 'RESERVED'
 WHEN 'Загородный дом у предгорья' THEN 'SOLD' ELSE 'DRAFT' END
WHERE created_by IS NULL AND id IN (SELECT property_id FROM demo_property_contacts)
AND title IN ('Таунхаус с собственной террасой','Загородный дом у предгорья','Апартаменты в деловом центре')
AND status='PUBLISHED' AND NOT EXISTS(SELECT FROM applications WHERE property_id=properties.id)
AND NOT EXISTS(SELECT FROM favorites WHERE property_id=properties.id);
