-- Made-up people and content for the demo. Nobody here is real. Runs after the accounts exist (server.js).
create or replace function pg_temp.be(who text) returns uuid language plpgsql as $$
declare u uuid; begin select id into strict u from auth.users where email = who || '@example.com'; perform set_config('request.jwt.claims', json_build_object('sub', u, 'role', 'authenticated', 'email', who || '@example.com')::text, false), set_config('request.jwt.claim.sub', u::text, false); return u; end $$;
create or replace function pg_temp.id(who text) returns uuid language sql as $$ select id from auth.users where email = who || '@example.com' $$;
create or replace function pg_temp.space(k text) returns uuid language sql as $$ select id from public.spaces where key = k $$;

do $$
declare r record; u uuid; c uuid; g uuid; w uuid; t uuid; o uuid; n integer := 0; shop bigint;
begin
  -- Who they are
  for r in select * from (values
    ('student', 'Ananya Joshi', 'student', 'B.Tech', 'Civil Engineering', 'Technology', '2nd year', 'f', 'hostel:saraswati', 2025),
    ('kabir', 'Kabir Mehta', 'student', 'B.Tech', 'Civil Engineering', 'Technology', '2nd year', 'm', 'hostel:patel', 2025),
    ('ritika', 'Ritika Bisht', 'student', 'B.Tech', 'Civil Engineering', 'Technology', '2nd year', 'f', 'hostel:saraswati', 2025),
    ('arjun', 'Arjun Nautiyal', 'student', 'B.Tech', 'Civil Engineering', 'Technology', '2nd year', 'm', 'hostel:patel', 2025),
    ('sneha', 'Sneha Pal', 'student', 'B.Tech', 'Computer Engineering', 'Technology', '3rd year', 'f', 'hostel:mandakini-1', 2024),
    ('dev', 'Dev Chauhan', 'student', 'B.Tech', 'Mechanical Engineering', 'Technology', '3rd year', 'm', 'hostel:silver-jubilee', 2024),
    ('farah', 'Farah Khan', 'student', 'B.Sc. Agriculture', '', 'Agriculture', '1st year', 'f', 'hostel:gandhi', 2026),
    ('nikhil', 'Nikhil Rana', 'student', 'B.Sc. Agriculture', '', 'Agriculture', '2nd year', 'm', 'hostel:chitranjan-1', 2025),
    ('tara', 'Tara Negi', 'student', 'B.V.Sc. & A.H.', '', 'Veterinary and Animal Sciences', '2nd year', 'f', 'hostel:gangotri', 2025),
    ('imran', 'Imran Ali', 'student', 'M.Sc.', 'Agronomy', 'Agriculture', '1st year', 'm', 'hostel:shivalik', 2026)
  ) v(mail, name, role, degree, dept, college, year, sex, hall, joined) loop
    u := pg_temp.be(r.mail); n := n + 1;
    update public.profiles set ready = true, listed = true, name = r.name, role = r.role, degree = r.degree, department = r.dept, college = r.college, year = r.year, seen_as = 'public' where id = u;
    perform public.agree('2027-01-05', true);
    perform public.id_claim((41000 + n)::text, r.joined, r.sex, false, pg_temp.space(r.hall), false, jsonb_build_object('name', true, 'course', concat_ws(', ', r.degree, nullif(r.dept, '')), 'year', r.joined));
  end loop;
  u := pg_temp.be('prof'); update public.profiles set ready = true, listed = true, name = 'Dr. Meenakshi Rao', role = 'teacher', department = 'Civil Engineering', college = 'Technology', year = 'Teacher', work = 'Associate Professor', seen_as = 'public' where id = u; perform public.agree('2027-01-05', true);
  u := pg_temp.be('alum'); update public.profiles set ready = true, listed = true, name = 'Rohit Saini', role = 'alumni', degree = 'B.Tech', department = 'Civil Engineering', college = 'Technology', to_year = 2019, year = 'Class of 2019', work = 'Site engineer', seen_as = 'public' where id = u; perform public.agree('2027-01-05', true);
  u := pg_temp.be('team'); update public.profiles set ready = true, listed = true, name = 'Demo Team', role = 'student', degree = 'B.Tech', department = 'Computer Engineering', college = 'Technology', year = '4th year', seen_as = 'public' where id = u; perform public.agree('2027-01-05', true);
  update public.profiles set admin = true where id = u; insert into public.team (person, title, owner, told) values (u, 'Runs the app', true, true) on conflict (person) do update set owner = true;

  -- The team accepts all IDs but two, so that there is something to decide.
  perform pg_temp.be('team');
  for r in select i.person from public.student_ids i where i.person not in (pg_temp.id('farah'), pg_temp.id('nikhil')) loop perform public.id_decide(r.person, true, ''); end loop;
  perform public.confirm_person(pg_temp.id('prof'));

  -- Notices and a survey
  insert into public.notices (title, body, by, created_at) values ('Library open till midnight', 'During the exams the central library stays open till 12 at night.', pg_temp.id('team'), now() - interval '3 hours'), ('Sports week begins Monday', 'Names for cricket, football and athletics are taken at the gymkhana till Saturday.', pg_temp.id('team'), now() - interval '2 days');
  insert into public.surveys (title, questions, by) values ('Mess food this month', '[{"q": "How was the food?"}, {"q": "What should change?"}]', pg_temp.id('team'));

  -- Shops with prices, to compare
  for r in select * from (values
    ('Hilltop Cafe', 'Badi Market', '8 am to 11 pm', 'Momo and coffee', '[{"g":"Snacks","n":"Veg momo","h":40,"p":70},{"g":"Snacks","n":"Paneer roll","p":80},{"g":"Snacks","n":"Samosa","p":12},{"g":"Drinks","n":"Tea","p":10},{"g":"Drinks","n":"Cold coffee","p":50}]'),
    ('Green Leaf Restaurant', 'Chhoti Market', '10 am to 10 pm', 'Thali at lunch', '[{"g":"Meals","n":"Veg thali","p":90},{"g":"Meals","n":"Rajma rice","p":70},{"g":"Meals","n":"Veg fried rice","p":80},{"g":"Snacks","n":"Veg momo","h":35,"p":60},{"g":"Drinks","n":"Tea","p":10}]'),
    ('Night Owl Canteen', 'Near the library', '5 pm to 2 am', '', '[{"g":"Snacks","n":"Maggi","p":30},{"g":"Snacks","n":"Veg momo","h":45,"p":80},{"g":"Snacks","n":"Samosa","p":10},{"g":"Drinks","n":"Tea","p":12}]')
  ) v(name, place, hours, note, menu) loop
    perform public.shop_save(null, jsonb_build_object('name', r.name, 'kind', 'food', 'place', r.place, 'phone', '9000000000', 'hours', r.hours, 'note', r.note, 'agreed', true, 'live', true, 'menu', r.menu::jsonb));
  end loop;

  -- Market
  for r in select * from (values ('kabir', 'product', 'Study lamp', 'Two brightness levels, works well', 250), ('sneha', 'product', 'Engineering drawing kit', 'Used for one semester', 400), ('dev', 'product', 'Bicycle, 21 gears', 'New tyres, lock included', 3800), ('tara', 'product', 'Lab coat, size M', 'Washed and ironed', 150), ('imran', 'service', 'Thesis formatting', 'Margins, contents and references', 300)) v(mail, kind, title, note, price) loop
    u := pg_temp.be(r.mail); insert into public.offers (owner, by_name, kind, title, note, price) values (u, (select name from public.profiles where id = u), r.kind, r.title, r.note, r.price);
  end loop;
  u := pg_temp.be('ritika'); insert into public.offers (owner, by_name, kind, title, note, price) values (u, 'Ritika Bisht', 'want', 'A poster for our tech fest', 'A2 size, by Friday', 600) returning id into w;
  perform pg_temp.be('sneha'); perform public.make_bid(w, 450, 3, 'I can show you two earlier posters.'); perform pg_temp.be('dev'); perform public.make_bid(w, 500, 2, '');

  -- Discussions
  perform pg_temp.be('kabir'); t := public.talk_say('Which elective is better for structures: advanced concrete or steel design?', '{}', '', '', null, null);
  perform pg_temp.be('alum'); perform public.talk_say('Steel, if you want to work on site. I use it every day.', '{}', '', '', null, t); perform pg_temp.be('sneha'); perform public.talk_say('Ask for last year''s notes, they are very good.', '{}', '', '', null, t);
  perform pg_temp.be('nikhil'); perform public.talk_say('The mustard fields near the crop research centre are in full bloom. Go before sunset!', '{}', '', '', null, null);
  perform pg_temp.be('tara'); perform public.talk_say('Free vaccination camp for campus dogs on Sunday, 10 am, at the veterinary clinic. Volunteers welcome.', '{}', '', '', null, null);

  -- The class group and private messages of the student
  select s.id into g from public.spaces s join public.space_members m on m.space = s.id where s.kind = 'class' and m.person = pg_temp.id('student') limit 1;
  for r in select * from (values ('kabir', 'Is the surveying lab at 9 or 10 tomorrow?', 50), ('ritika', '10. Sir changed it today.', 44), ('arjun', 'Bring the field book, it will be checked.', 30), ('prof', 'Please revise chapter 4 before the lab.', 20)) v(mail, words, ago) loop
    u := pg_temp.be(r.mail); if exists (select 1 from public.space_members where space = g and person = u) then insert into public.posts (space, author, by_name, body, created_at) values (g, u, (select name from public.profiles where id = u), r.words, now() - make_interval(mins => r.ago)); end if;
  end loop;
  perform pg_temp.be('ritika'); perform public.dm_send(pg_temp.id('student'), 'Are you coming to the library after dinner?'); perform pg_temp.be('kabir'); perform public.dm_send(pg_temp.id('student'), 'I have the notes you asked for.');
  perform pg_temp.be('student'); perform public.chat_send('p.' || pg_temp.id('ritika'), 'Yes, at 8. Keep a seat!'); perform public.start_group('Civil study circle', 'study', 'Problems and old papers, every evening', false);

  -- Tuk-tuk: two drivers with papers, the switch on, and some rides of the past days
  for r in select * from (values ('driver', 'Ramesh Kumar', 'UK06 TA 0001'), ('driver2', 'Suresh Lal', 'UK06 TA 0002')) v(mail, name, tag) loop
    u := pg_temp.be(r.mail); update public.profiles set ready = true, name = r.name, college = 'Tuk-tuk driver', year = 'Driver' where id = u; perform public.agree('2027-01-05', true);
    insert into storage.objects (bucket_id, name, owner) select 'driver_papers', u || '/' || k || 'demo0001.jpg', u from unnest(array['licence', 'registration', 'insurance']) k;
    perform public.ride_apply(r.name, r.tag, u || '/licencedemo0001.jpg', u || '/registrationdemo0001.jpg', u || '/insurancedemo0001.jpg');
    if r.mail = 'driver' then perform pg_temp.be('team'); perform public.ride_decide(u, 'ok', ''); end if;
  end loop;
  perform pg_temp.be('team'); perform public.ride_set_open(true);
  insert into private.rides (student, driver, state, from_name, to_name, people, km, asked_at, accepted_at, arrived_at, started_at, ended_at, driver_stars, rider_stars)
    select pg_temp.id(v.s), pg_temp.id('driver'), 'done', v.a, v.b, v.n, v.km, now() - v.ago, now() - v.ago + interval '1 minute', now() - v.ago + interval '4 minutes', now() - v.ago + interval '5 minutes', now() - v.ago + interval '14 minutes', v.stars, 5
    from (values ('student', 'Saraswati Bhawan', 'Central Library', 1, 1.6, interval '26 hours', 5), ('student', 'Badi Market', 'Saraswati Bhawan', 2, 2.1, interval '3 days', 4), ('kabir', 'Patel Bhawan', 'College of Technology', 3, 1.2, interval '5 hours', 5), ('sneha', 'Mandakini Bhawan I', 'Railway station', 2, 4.8, interval '2 days', 5)) v(s, a, b, n, km, ago, stars);

  -- Nobody joined all at once.
  update public.profiles set created_at = now() - make_interval(days => 2 + (('x' || substr(md5(id::text), 1, 2))::bit(8)::integer % 40));
end $$;
